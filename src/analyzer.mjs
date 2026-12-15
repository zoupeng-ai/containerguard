/**
 * ContainerGuard — 18 CIS Security & Layer-Bloat Rules + Hardened Patch Generator
 * Pure ESM, zero runtime dependencies, zero Node-only imports (runs identically in Node & browser).
 */

import { detectFormat, parseDockerfile, parseYamlDocuments } from './parser.mjs';

export const SEVERITY_WEIGHT = Object.freeze({
  critical: 20,
  high: 10,
  medium: 5,
  info: 2,
});

export const SEVERITY_RANK = Object.freeze({
  critical: 4,
  high: 3,
  medium: 2,
  info: 1,
});

const SECRET_KEY_RE =
  /(?:^|_)(?:PASSWORD|PASSWD|PWD|SECRET|API_KEY|APIKEY|ACCESS_KEY|SECRET_KEY|PRIVATE_KEY|AUTH_TOKEN|ACCESS_TOKEN|TOKEN|JWT_SECRET|STRIPE_KEY|OPENAI_API_KEY|DB_PASS|DATABASE_URL|MYSQL_ROOT_PASSWORD|POSTGRES_PASSWORD|REDIS_PASSWORD)(?:$|_)/i;

const PLACEHOLDER_VAL_RE =
  /^(?:|\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|<[^>]+>|CHANGE_ME|REPLACE_ME|YOUR_.*|EXAMPLE.*|DUMMY|TEST|null|undefined|false|true)$/i;

const DB_CACHE_PORTS = new Set([5432, 3306, 6379, 27017, 9200, 11211, 1433]);

function isUnpinnedImage(imageRaw, stageAliases = new Set()) {
  const image = String(imageRaw || '').trim();
  if (!image) return false;
  const lower = image.toLowerCase();
  if (lower === 'scratch') return false;
  if (stageAliases.has(lower)) return false;
  if (image.includes('@sha256:')) return false;
  if (image.includes('$')) return false; // Build-arg parameterized base image
  const lastSlash = image.lastIndexOf('/');
  const colonIdx = image.lastIndexOf(':');
  if (colonIdx <= lastSlash) {
    return true; // Missing tag completely
  }
  const tag = image.slice(colonIdx + 1).toLowerCase();
  return tag === '' || tag === 'latest';
}

function parseKeyValueAssignments(args) {
  const pairs = [];
  const raw = String(args || '').trim();
  if (!raw) return pairs;

  // Handle KEY=VALUE ... (possibly multiple on one line) vs legacy `ENV KEY VALUE`
  if (raw.includes('=')) {
    const regex = /([A-Za-z_][A-Za-z0-9_]*)=("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|\S*)/g;
    let m;
    while ((m = regex.exec(raw)) !== null) {
      let val = m[2];
      if (
        (val.startsWith('"') && val.endsWith('"')) ||
        (val.startsWith("'") && val.endsWith("'"))
      ) {
        val = val.slice(1, -1);
      }
      pairs.push({ key: m[1], value: val });
    }
  } else {
    const m = raw.match(/^([A-Za-z_][A-Za-z0-9_]*)(?:\s+(.*))?$/);
    if (m) {
      pairs.push({ key: m[1], value: (m[2] || '').trim() });
    }
  }
  return pairs;
}

function isSecretLiteral(key, value) {
  const k = String(key || '').trim();
  const v = String(value ?? '').trim();
  if (!k || !SECRET_KEY_RE.test(k)) return false;
  if (!v) return false;
  if (PLACEHOLDER_VAL_RE.test(v)) return false;
  // For DATABASE_URL, only flag if embedded password (`://user:pass@`)
  if (/DATABASE_URL/i.test(k) && !/:\/\/[^:/@\s]+:[^@\s]+@/.test(v)) {
    return false;
  }
  return true;
}

function auditDockerfile(content) {
  const parsed = parseDockerfile(content);
  const findings = [];
  const stageAliases = new Set();

  if (parsed.stages.length === 0) {
    return { format: 'dockerfile', stages: 0, findings };
  }

  // Check global ARG secrets before first FROM
  for (const argInst of parsed.globalArgs) {
    for (const { key, value } of parseKeyValueAssignments(argInst.args)) {
      if (isSecretLiteral(key, value)) {
        findings.push({
          ruleId: 'DK004',
          severity: 'critical',
          line: argInst.line,
          stage: 'global',
          title: `Hardcoded secret in global ARG "${key}"`,
          detail: `ARG "${key}" contains a literal credential that leaks into image build history and metadata.`,
          remediation: 'Pass secrets at build time via BuildKit `--mount=type=secret` or inject at runtime via orchestrator secrets.',
        });
      }
    }
  }

  const finalStageIdx = parsed.stages.length - 1;

  for (const stage of parsed.stages) {
    const stageLabel = stage.alias ? `stage:${stage.alias}` : `stage#${stage.index + 1}`;
    const isFinal = stage.index === finalStageIdx;

    // DK002: Unpinned base image
    if (isUnpinnedImage(stage.image, stageAliases)) {
      findings.push({
        ruleId: 'DK002',
        severity: 'high',
        line: stage.line,
        stage: stageLabel,
        title: `Unpinned base image "${stage.image}"`,
        detail: 'Base image uses `:latest` or omits an explicit version tag / SHA-256 digest, risking non-reproducible builds and supply-chain drift.',
        remediation: 'Pin to an explicit version tag and/or immutable digest (e.g. `node:22.12-alpine@sha256:...`).',
      });
    }
    if (stage.alias) {
      stageAliases.add(stage.alias.toLowerCase());
    }

    let finalUser = null;
    let finalUserLine = stage.line;
    let hasHealthcheck = false;
    let hasHealthcheckNone = false;
    let healthcheckLine = stage.line;
    let firstCopyAllLine = null;
    let hasDevTooling = false;
    let devToolingLine = stage.line;

    for (const inst of stage.instructions) {
      if (inst.cmd === 'USER') {
        finalUser = inst.args.trim().split(/\s+/)[0] || '';
        finalUserLine = inst.line;
      }

      if (inst.cmd === 'HEALTHCHECK') {
        if (/^NONE\b/i.test(inst.args.trim())) {
          hasHealthcheckNone = true;
          hasHealthcheck = false;
        } else {
          hasHealthcheck = true;
          hasHealthcheckNone = false;
        }
        healthcheckLine = inst.line;
      }

      // DK004: Hardcoded secret in ENV or ARG
      if (inst.cmd === 'ENV' || inst.cmd === 'ARG') {
        for (const { key, value } of parseKeyValueAssignments(inst.args)) {
          if (isSecretLiteral(key, value)) {
            findings.push({
              ruleId: 'DK004',
              severity: 'critical',
              line: inst.line,
              stage: stageLabel,
              title: `Hardcoded secret in ${inst.cmd} "${key}"`,
              detail: `${inst.cmd} "${key}" bakes a plaintext credential into the image layer (recoverable via \`docker history\` / \`docker inspect\`).`,
              remediation: 'Remove hardcoded credentials from Dockerfile; inject at runtime via Kubernetes secretKeyRef or Docker secrets.',
            });
          }
        }
      }

      // DK006: ADD used instead of COPY
      if (inst.cmd === 'ADD') {
        findings.push({
          ruleId: 'DK006',
          severity: 'medium',
          line: inst.line,
          stage: stageLabel,
          title: 'ADD instruction used instead of COPY',
          detail: '`ADD` auto-extracts archives and fetches remote URLs silently, increasing supply-chain and zip-slip risk.',
          remediation: 'Replace `ADD` with `COPY` (or explicit `curl` + SHA-256 checksum verification when fetching remote files).',
        });
      }

      // Track broad COPY . . before dependency install (DK007)
      if (inst.cmd === 'COPY' || inst.cmd === 'ADD') {
        const cleanedArgs = inst.args.replace(/--\S+=\S+\s*/g, '').trim();
        if (/^(?:\.|\.?\/)\s+(?:\.|\.?\/|\/app\b|\/src\b|\/workspace\b)/i.test(cleanedArgs)) {
          if (firstCopyAllLine === null) {
            firstCopyAllLine = inst.line;
          }
        }
      }

      if (inst.cmd === 'RUN') {
        const cmdText = inst.args;

        // DK003: Pipe-to-shell (curl|sh, wget|bash)
        if (/(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|ash|dash)\b/i.test(cmdText)) {
          findings.push({
            ruleId: 'DK003',
            severity: 'critical',
            line: inst.line,
            stage: stageLabel,
            title: 'Remote script piped directly to shell (`curl/wget | sh`)',
            detail: 'Piping unverified remote scripts directly into a shell enables silent MITM or upstream supply-chain compromise.',
            remediation: 'Download to a file, verify its SHA-256 checksum against a pinned digest, then execute.',
          });
        }

        // DK005: apt-get / apk layer bloat & cache leak
        if (/\bapt-get\s+install\b/i.test(cmdText)) {
          const hasNoRecommends = /--no-install-recommends\b/i.test(cmdText);
          const hasCleanup = /rm\s+-[^\s]*r[^\s]*f[^\s]*\s+\/var\/lib\/apt\/lists\/\*|rm\s+-rf\s+\/var\/lib\/apt\/lists/i.test(cmdText);
          if (!hasNoRecommends || !hasCleanup) {
            findings.push({
              ruleId: 'DK005',
              severity: 'high',
              line: inst.line,
              stage: stageLabel,
              title: 'apt-get install missing `--no-install-recommends` or cache cleanup',
              detail: 'Installing apt packages without `--no-install-recommends` and `rm -rf /var/lib/apt/lists/*` in the same RUN layer bloats image size and attack surface.',
              remediation: 'Use `apt-get update && apt-get install -y --no-install-recommends <pkgs> && rm -rf /var/lib/apt/lists/*`.',
            });
          }
        }
        if (/\bapk\s+add\b/i.test(cmdText)) {
          const hasNoCache = /--no-cache\b/i.test(cmdText);
          const hasApkClean = /rm\s+-rf\s+\/var\/cache\/apk\/\*/i.test(cmdText);
          if (!hasNoCache && !hasApkClean) {
            findings.push({
              ruleId: 'DK005',
              severity: 'high',
              line: inst.line,
              stage: stageLabel,
              title: 'apk add missing `--no-cache` flag',
              detail: 'Running `apk add` without `--no-cache` leaves package index caches baked into the image layer.',
              remediation: 'Use `apk add --no-cache <pkgs>`.',
            });
          }
        }

        // DK007: Dependency install occurring AFTER `COPY . .`
        if (
          firstCopyAllLine !== null &&
          /\b(?:npm\s+(?:ci|install)|pnpm\s+install|yarn\s+install|pip3?\s+install|poetry\s+install|go\s+mod\s+download|bundle\s+install|cargo\s+(?:fetch|build))\b/i.test(cmdText)
        ) {
          findings.push({
            ruleId: 'DK007',
            severity: 'high',
            line: inst.line,
            stage: stageLabel,
            title: 'Dependency install runs after `COPY . .` (layer cache invalidated)',
            detail: `Full repository copy on line ${firstCopyAllLine} happens before dependency installation on line ${inst.line}, invalidating Docker layer cache on every source edit.`,
            remediation: 'Copy only manifest/lockfiles (`package*.json`, `requirements.txt`, `go.mod`) first, run dependency install, then `COPY . .`.',
          });
        }

        // DK009: chmod 777 or sudo in container
        if (/\bchmod\s+(?:-[A-Za-z]+\s+)*(?:0?777|a\+rwx)\b/i.test(cmdText)) {
          findings.push({
            ruleId: 'DK009',
            severity: 'high',
            line: inst.line,
            stage: stageLabel,
            title: 'World-writable permissions (`chmod 777`) set in container',
            detail: 'Setting `chmod 777` permits any user/process to overwrite executables or config files.',
            remediation: 'Use least-privilege ownership (`COPY --chown=appuser:appgroup`) and `chmod 750` / `640`.',
          });
        }
        if (/\b(?:apt-get\s+install|apk\s+add|yum\s+install|dnf\s+install)\b[^&\n;]*\bsudo\b/i.test(cmdText)) {
          findings.push({
            ruleId: 'DK009',
            severity: 'high',
            line: inst.line,
            stage: stageLabel,
            title: '`sudo` installed inside production container',
            detail: 'Installing `sudo` inside a container expands privilege-escalation surface and violates CIS Docker Benchmark 4.1.',
            remediation: 'Remove `sudo`; run privileged build steps before switching to a non-root `USER`.',
          });
        }

        // DK010: Single-stage build with dev/compiler tooling
        if (
          /\b(?:build-essential|gcc|g\+\+|make|cmake|python3-dev|cargo\s+build|go\s+build|npm\s+run\s+build|tsc\b|mvn\s+package|gradle\s+build)\b/i.test(cmdText)
        ) {
          hasDevTooling = true;
          devToolingLine = inst.line;
        }
      }
    }

    // Final-stage-only checks (ensures builder-stage USER cannot fool final runtime stage!)
    if (isFinal) {
      const isRootUser =
        !finalUser ||
        /^root(?::|$)/i.test(finalUser) ||
        /^0(?::|$)/.test(finalUser);
      if (isRootUser) {
        findings.push({
          ruleId: 'DK001',
          severity: 'critical',
          line: finalUser ? finalUserLine : stage.line,
          stage: stageLabel,
          title: 'Final runtime stage runs as `root` (missing non-root USER)',
          detail: finalUser
            ? `Final stage explicitly sets \`USER ${finalUser}\`, running the container process with root privileges (CIS 4.1).`
            : 'Final runtime stage does not specify a non-root `USER` instruction (defaults to UID 0 / root, CIS 4.1).',
          remediation: 'Create a dedicated unprivileged user (`adduser -D -u 10001 appuser`) and set `USER 10001` in the final stage.',
        });
      }

      if (!hasHealthcheck) {
        findings.push({
          ruleId: 'DK008',
          severity: 'medium',
          line: hasHealthcheckNone ? healthcheckLine : stage.line,
          stage: stageLabel,
          title: 'Missing `HEALTHCHECK` instruction in final runtime stage',
          detail: 'Without a `HEALTHCHECK` (CIS 4.6), container runtimes cannot distinguish healthy processes from wedged/deadlocked ones.',
          remediation: 'Add a lightweight `HEALTHCHECK --interval=30s --timeout=3s CMD ...` instruction in the final stage.',
        });
      }

      if (parsed.stages.length === 1 && hasDevTooling) {
        findings.push({
          ruleId: 'DK010',
          severity: 'info',
          line: devToolingLine,
          stage: stageLabel,
          title: 'Single-stage Dockerfile includes build/compiler tooling',
          detail: 'Keeping compilers or build chains in the final image inflates size and leaves exploitable binaries at runtime.',
          remediation: 'Convert to a multi-stage build (`FROM ... AS builder` -> copy only compiled artifacts into a slim/distroless final stage).',
        });
      }
    }
  }

  return {
    format: 'dockerfile',
    stages: parsed.stages.length,
    findings,
  };
}

function getPodSpecFromK8sDoc(doc) {
  const kind = String(doc.kind || '');
  if (kind === 'Pod' && doc.spec && typeof doc.spec === 'object') {
    return doc.spec;
  }
  if (kind === 'CronJob' && doc.spec?.jobTemplate?.spec?.template?.spec) {
    return doc.spec.jobTemplate.spec.template.spec;
  }
  if (doc.spec?.template?.spec && typeof doc.spec.template.spec === 'object') {
    return doc.spec.template.spec;
  }
  return null;
}

function auditK8sDocuments(docs) {
  const findings = [];
  let workloadCount = 0;

  for (const doc of docs) {
    const kind = String(doc.kind || 'Resource');
    const name = String(doc.metadata?.name || 'unnamed');
    const target = `${kind}/${name}`;
    const podSpec = getPodSpecFromK8sDoc(doc);
    if (!podSpec) continue;
    workloadCount += 1;

    const podLines = podSpec.__lines || {};
    const podLine = podSpec.__line || doc.__line || 1;

    // K8S002: hostNetwork / hostPID / hostIPC / docker.sock mount
    for (const flag of ['hostNetwork', 'hostPID', 'hostIPC']) {
      if (podSpec[flag] === true) {
        findings.push({
          ruleId: 'K8S002',
          severity: 'critical',
          line: podLines[flag] || podLine,
          stage: target,
          title: `Host namespace shared (\`${flag}: true\`)`,
          detail: `Enabling \`${flag}: true\` breaks container isolation and exposes host processes/sockets (CIS Kubernetes 5.2.x).`,
          remediation: `Remove \`${flag}: true\` or set it to \`false\`.`,
        });
      }
    }

    const volumes = Array.isArray(podSpec.volumes) ? podSpec.volumes : [];
    for (const vol of volumes) {
      const hp = vol?.hostPath?.path;
      if (typeof hp === 'string' && /\/var\/run\/docker\.sock|\/run\/containerd\/containerd\.sock|\/var\/run\/crio/i.test(hp)) {
        findings.push({
          ruleId: 'K8S002',
          severity: 'critical',
          line: vol.__line || podLine,
          stage: target,
          title: `Container runtime socket mounted (\`${hp}\`)`,
          detail: 'Mounting the host Docker/containerd socket grants full root-equivalent control over the host node.',
          remediation: 'Remove the runtime socket hostPath mount; use rootless Kaniko/BuildKit or isolated APIs instead.',
        });
      }
    }

    const podSec = podSpec.securityContext || {};
    const containers = [
      ...(Array.isArray(podSpec.containers) ? podSpec.containers : []),
      ...(Array.isArray(podSpec.initContainers) ? podSpec.initContainers : []),
    ];

    for (const c of containers) {
      if (!c || typeof c !== 'object') continue;
      const cName = String(c.name || 'container');
      const cTarget = `${target}:${cName}`;
      const cLine = c.__line || podLine;
      const cLines = c.__lines || {};
      const sc = c.securityContext || {};
      const scLines = sc.__lines || {};

      // K8S001: privileged or allowPrivilegeEscalation
      if (sc.privileged === true) {
        findings.push({
          ruleId: 'K8S001',
          severity: 'critical',
          line: scLines.privileged || sc.__line || cLine,
          stage: cTarget,
          title: 'Container runs in `privileged: true` mode',
          detail: 'Privileged containers bypass nearly all Linux kernel isolation and can escape to the host.',
          remediation: 'Set `securityContext.privileged: false` and grant only specific minimal Linux capabilities if needed.',
        });
      }
      if (sc.allowPrivilegeEscalation === true) {
        findings.push({
          ruleId: 'K8S001',
          severity: 'critical',
          line: scLines.allowPrivilegeEscalation || sc.__line || cLine,
          stage: cTarget,
          title: '`allowPrivilegeEscalation: true` enabled',
          detail: 'Allows child processes to gain more privileges than the parent process via setuid/file capabilities.',
          remediation: 'Explicitly set `securityContext.allowPrivilegeEscalation: false`.',
        });
      }

      // K8S003: Hardened securityContext checks
      const runAsNonRoot = sc.runAsNonRoot === true || podSec.runAsNonRoot === true;
      const readOnlyRoot = sc.readOnlyRootFilesystem === true;
      const droppedCaps = Array.isArray(sc.capabilities?.drop)
        ? sc.capabilities.drop.map((x) => String(x).toUpperCase())
        : [];
      const dropsAll = droppedCaps.includes('ALL');

      const missingHardening = [];
      if (!runAsNonRoot) missingHardening.push('runAsNonRoot: true');
      if (!readOnlyRoot) missingHardening.push('readOnlyRootFilesystem: true');
      if (!dropsAll) missingHardening.push('capabilities.drop: ["ALL"]');

      if (missingHardening.length > 0) {
        findings.push({
          ruleId: 'K8S003',
          severity: 'high',
          line: sc.__line || cLine,
          stage: cTarget,
          title: `Missing securityContext hardening (${missingHardening.join(', ')})`,
          detail: 'Container lacks essential CIS Kubernetes Pod Security Restricted controls.',
          remediation: 'Configure `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, and `capabilities.drop: ["ALL"]`.',
        });
      }

      // K8S004: Missing CPU/memory limits or requests
      const limits = c.resources?.limits || {};
      const requests = c.resources?.requests || {};
      const missingRes = [];
      if (!limits.cpu) missingRes.push('limits.cpu');
      if (!limits.memory) missingRes.push('limits.memory');
      if (!requests.cpu) missingRes.push('requests.cpu');
      if (!requests.memory) missingRes.push('requests.memory');
      if (missingRes.length > 0) {
        findings.push({
          ruleId: 'K8S004',
          severity: 'high',
          line: cLines.resources || cLine,
          stage: cTarget,
          title: `Missing resource quotas (${missingRes.join(', ')})`,
          detail: 'Unbounded containers can cause noisy-neighbor OOMKills and cluster-wide CPU starvation.',
          remediation: 'Define explicit `resources.requests` and `resources.limits` for both `cpu` and `memory`.',
        });
      }

      // K8S005: Unpinned image
      if (c.image && isUnpinnedImage(c.image)) {
        findings.push({
          ruleId: 'K8S005',
          severity: 'high',
          line: cLines.image || cLine,
          stage: cTarget,
          title: `Unpinned container image "${c.image}"`,
          detail: 'Using `:latest` or omitting a tag breaks rollout reproducibility and makes incident rollbacks unreliable.',
          remediation: 'Pin container image to an immutable release tag or `@sha256:` digest.',
        });
      }

      // K8S006: Plaintext secret in env:
      const envList = Array.isArray(c.env) ? c.env : [];
      for (const envItem of envList) {
        if (!envItem || typeof envItem !== 'object') continue;
        if (envItem.valueFrom?.secretKeyRef) continue;
        if (isSecretLiteral(envItem.name, envItem.value)) {
          findings.push({
            ruleId: 'K8S006',
            severity: 'critical',
            line: envItem.__line || cLines.env || cLine,
            stage: cTarget,
            title: `Plaintext secret in env "${envItem.name}"`,
            detail: `Environment variable "${envItem.name}" stores a hardcoded credential directly in the Kubernetes manifest.`,
            remediation: 'Reference a Kubernetes Secret using `valueFrom.secretKeyRef` (or External Secrets Operator).',
          });
        }
      }

      // K8S007: Missing livenessProbe or readinessProbe (only for regular containers, not initContainers)
      const isInit = Array.isArray(podSpec.initContainers) && podSpec.initContainers.includes(c);
      if (!isInit) {
        const missingProbes = [];
        if (!c.livenessProbe) missingProbes.push('livenessProbe');
        if (!c.readinessProbe) missingProbes.push('readinessProbe');
        if (missingProbes.length > 0) {
          findings.push({
            ruleId: 'K8S007',
            severity: 'medium',
            line: cLine,
            stage: cTarget,
            title: `Missing health probes (${missingProbes.join(', ')})`,
            detail: 'Without liveness and readiness probes, Kubernetes may route live traffic to unready or deadlocked pods.',
            remediation: 'Add both `livenessProbe` and `readinessProbe` pointing to lightweight health endpoints.',
          });
        }
      }
    }
  }

  return {
    format: 'k8s',
    stages: workloadCount,
    findings,
  };
}

function parseComposePortBinding(entry) {
  if (typeof entry === 'object' && entry !== null) {
    const hostIp = String(entry.host_ip || '0.0.0.0');
    const published = Number(entry.published || entry.target);
    const target = Number(entry.target || entry.published);
    return { hostIp, published, target, raw: JSON.stringify(entry) };
  }
  const s = String(entry || '').trim().replace(/\/(?:tcp|udp)$/i, '');
  const parts = s.split(':');
  if (parts.length === 3) {
    return {
      hostIp: parts[0] || '0.0.0.0',
      published: Number(parts[1]),
      target: Number(parts[2]),
      raw: s,
    };
  }
  if (parts.length === 2) {
    return {
      hostIp: '0.0.0.0', // Docker Compose binds unqualified host:container ports to 0.0.0.0!
      published: Number(parts[0]),
      target: Number(parts[1]),
      raw: s,
    };
  }
  return null;
}

function auditComposeDocuments(docs) {
  const findings = [];
  let serviceCount = 0;

  for (const doc of docs) {
    const services = doc.services;
    if (!services || typeof services !== 'object') continue;

    for (const [svcName, svc] of Object.entries(services)) {
      if (svcName.startsWith('__') || !svc || typeof svc !== 'object') continue;
      serviceCount += 1;
      const target = `service:${svcName}`;
      const svcLine = services.__lines?.[svcName] || svc.__line || 1;
      const svcLines = svc.__lines || {};

      // K8S001: privileged
      if (svc.privileged === true) {
        findings.push({
          ruleId: 'K8S001',
          severity: 'critical',
          line: svcLines.privileged || svcLine,
          stage: target,
          title: 'Compose service runs with `privileged: true`',
          detail: 'Privileged containers share full Linux capabilities with the host kernel.',
          remediation: 'Remove `privileged: true` and use `cap_drop: ["ALL"]` with `security_opt: ["no-new-privileges:true"]`.',
        });
      }

      // K8S002: host network / pid / ipc / docker.sock
      if (
        String(svc.network_mode || '').toLowerCase() === 'host' ||
        String(svc.pid || '').toLowerCase() === 'host' ||
        String(svc.ipc || '').toLowerCase() === 'host'
      ) {
        findings.push({
          ruleId: 'K8S002',
          severity: 'critical',
          line: svcLines.network_mode || svcLines.pid || svcLines.ipc || svcLine,
          stage: target,
          title: 'Compose service shares host namespace (`network_mode/pid/ipc: host`)',
          detail: 'Sharing host namespaces bypasses container network/process isolation.',
          remediation: 'Use an isolated bridge network instead of `host` mode.',
        });
      }

      const volumes = Array.isArray(svc.volumes) ? svc.volumes : [];
      for (const vol of volumes) {
        const volStr = typeof vol === 'string' ? vol : String(vol?.source || '');
        if (/\/var\/run\/docker\.sock|\/run\/containerd\/containerd\.sock/i.test(volStr)) {
          findings.push({
            ruleId: 'K8S002',
            severity: 'critical',
            line: svcLines.volumes || svcLine,
            stage: target,
            title: `Docker socket mounted in service (\`${volStr}\`)`,
            detail: 'Mounting `/var/run/docker.sock` gives the container root-level control over the Docker host.',
            remediation: 'Remove the docker.sock bind mount or place a tightly scoped read-only socket proxy in front.',
          });
        }
      }

      // K8S003: Missing non-root / read_only / cap_drop ALL
      const capDrop = Array.isArray(svc.cap_drop)
        ? svc.cap_drop.map((x) => String(x).toUpperCase())
        : [];
      const userVal = String(svc.user ?? '').trim();
      const nonRoot = Boolean(userVal) && !/^root(?::|$)|^0(?::|$)/i.test(userVal);
      const missingSec = [];
      if (!nonRoot) missingSec.push('non-root user');
      if (svc.read_only !== true) missingSec.push('read_only: true');
      if (!capDrop.includes('ALL')) missingSec.push('cap_drop: ["ALL"]');
      if (missingSec.length > 0) {
        findings.push({
          ruleId: 'K8S003',
          severity: 'high',
          line: svcLine,
          stage: target,
          title: `Missing Compose container hardening (${missingSec.join(', ')})`,
          detail: 'Service runs with default capabilities, writable root filesystem, or root user.',
          remediation: 'Add `user: "10001:10001"`, `read_only: true`, `cap_drop: ["ALL"]`, and `security_opt: ["no-new-privileges:true"]`.',
        });
      }

      // K8S004: Missing resource limits
      const hasLimits =
        Boolean(svc.deploy?.resources?.limits?.memory || svc.mem_limit) &&
        Boolean(svc.deploy?.resources?.limits?.cpus || svc.cpus);
      if (!hasLimits) {
        findings.push({
          ruleId: 'K8S004',
          severity: 'high',
          line: svcLines.deploy || svcLine,
          stage: target,
          title: 'Missing CPU/memory limits in Compose service',
          detail: 'Service has no memory/CPU cap (`deploy.resources.limits` or `mem_limit`/`cpus`).',
          remediation: 'Add `deploy.resources.limits` (`cpus` and `memory`) to prevent host OOM.',
        });
      }

      // K8S005: Unpinned image
      if (svc.image && isUnpinnedImage(svc.image)) {
        findings.push({
          ruleId: 'K8S005',
          severity: 'high',
          line: svcLines.image || svcLine,
          stage: target,
          title: `Unpinned image "${svc.image}"`,
          detail: 'Unpinned or `:latest` image tags introduce silent breaking upgrades and supply-chain risk.',
          remediation: 'Pin image to an explicit minor/patch version tag or SHA-256 digest.',
        });
      }

      // K8S006: Plaintext secret in environment
      const env = svc.environment;
      if (Array.isArray(env)) {
        for (const item of env) {
          const s = String(item || '');
          const eqIdx = s.indexOf('=');
          if (eqIdx !== -1) {
            const k = s.slice(0, eqIdx).trim();
            const v = s.slice(eqIdx + 1).trim();
            if (isSecretLiteral(k, v)) {
              findings.push({
                ruleId: 'K8S006',
                severity: 'critical',
                line: svcLines.environment || svcLine,
                stage: target,
                title: `Plaintext secret in Compose environment "${k}"`,
                detail: `Hardcoded credential "${k}" committed in docker-compose.yml leaks across git history.`,
                remediation: 'Reference `${' + k + '}` from an untracked `.env` or use Docker Compose `secrets:`.',
              });
            }
          }
        }
      } else if (env && typeof env === 'object') {
        for (const [k, v] of Object.entries(env)) {
          if (k.startsWith('__')) continue;
          if (isSecretLiteral(k, v)) {
            findings.push({
              ruleId: 'K8S006',
              severity: 'critical',
              line: env.__lines?.[k] || svcLines.environment || svcLine,
              stage: target,
              title: `Plaintext secret in Compose environment "${k}"`,
              detail: `Hardcoded credential "${k}" committed in docker-compose.yml leaks across git history.`,
              remediation: 'Reference `${' + k + '}` from an untracked `.env` or use Docker Compose `secrets:`.',
            });
          }
        }
      }

      // K8S007: Missing healthcheck
      if (!svc.healthcheck) {
        findings.push({
          ruleId: 'K8S007',
          severity: 'medium',
          line: svcLine,
          stage: target,
          title: 'Missing `healthcheck` in Compose service',
          detail: 'Without `healthcheck`, `depends_on: condition: service_healthy` and orchestrator restarts cannot verify readiness.',
          remediation: 'Add a `healthcheck` block (`test`, `interval`, `timeout`, `retries`).',
        });
      }

      // K8S008: DB/cache port bound to 0.0.0.0
      const ports = Array.isArray(svc.ports) ? svc.ports : [];
      for (const p of ports) {
        const parsedPort = parseComposePortBinding(p);
        if (!parsedPort) continue;
        const isPublicBind =
          parsedPort.hostIp === '0.0.0.0' ||
          parsedPort.hostIp === '::' ||
          parsedPort.hostIp === '';
        if (
          isPublicBind &&
          (DB_CACHE_PORTS.has(parsedPort.target) || DB_CACHE_PORTS.has(parsedPort.published))
        ) {
          findings.push({
            ruleId: 'K8S008',
            severity: 'high',
            line: svcLines.ports || svcLine,
            stage: target,
            title: `Database/cache port exposed on 0.0.0.0 (\`${parsedPort.raw}\`)`,
            detail: `Binding port ${parsedPort.target} to all interfaces (0.0.0.0) exposes database/cache services directly on the host network (bypassing UFW on Linux!).`,
            remediation: `Bind strictly to loopback (\`127.0.0.1:${parsedPort.published}:${parsedPort.target}\`) or remove \`ports:\` and use internal Compose networking.`,
          });
        }
      }
    }
  }

  return {
    format: 'compose',
    stages: serviceCount,
    findings,
  };
}

export function generateHardenedPatch(format) {
  if (format === 'dockerfile') {
    return `# Hardened Multi-Stage Dockerfile (CIS Docker Benchmark + Layer Cache)
FROM node:22.12-alpine AS builder
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts
COPY . .
RUN npm run build && npm prune --omit=dev

FROM node:22.12-alpine AS runtime
WORKDIR /app
RUN addgroup -S -g 10001 appgroup && adduser -S -u 10001 -G appgroup appuser
COPY --from=builder --chown=appuser:appgroup /app/node_modules ./node_modules
COPY --from=builder --chown=appuser:appgroup /app/dist ./dist
COPY --from=builder --chown=appuser:appgroup /app/package.json ./package.json
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \\
  CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1
CMD ["node", "dist/server.js"]`;
  }
  if (format === 'k8s') {
    return `# Hardened Kubernetes Pod & Container SecurityContext + Resources + Probes Patch
spec:
  template:
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        fsGroup: 10001
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: app
          image: ghcr.io/org/app:1.4.2
          securityContext:
            privileged: false
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          env:
            - name: DATABASE_PASSWORD
              valueFrom:
                secretKeyRef:
                  name: app-secrets
                  key: db-password
          resources:
            requests:
              cpu: "100m"
              memory: "128Mi"
            limits:
              cpu: "500m"
              memory: "512Mi"
          livenessProbe:
            httpGet:
              path: /healthz
              port: 8080
          readinessProbe:
            httpGet:
              path: /readyz
              port: 8080`;
  }
  return `# Hardened Docker Compose Service Patch
services:
  postgres:
    image: postgres:16.6-alpine
    user: "70:70"
    read_only: true
    tmpfs:
      - /tmp
      - /var/run/postgresql
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    ports:
      - "127.0.0.1:5432:5432"
    environment:
      POSTGRES_PASSWORD: \${POSTGRES_PASSWORD}
    deploy:
      resources:
        limits:
          cpus: "1.0"
          memory: 512M
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U postgres"]
      interval: 15s
      timeout: 3s
      retries: 3`;
}

export function computeSecurityScore(findings) {
  let deduction = 0;
  for (const f of findings) {
    deduction += SEVERITY_WEIGHT[f.severity] ?? 2;
  }
  const score = Math.max(0, 100 - deduction);
  let grade = 'F';
  if (score >= 90) grade = 'A';
  else if (score >= 80) grade = 'B';
  else if (score >= 65) grade = 'C';
  else if (score >= 50) grade = 'D';
  return { score, grade };
}

/**
 * Audit Dockerfile, Kubernetes YAML, or Docker Compose text.
 */
export function auditContainerConfig(content, options = {}) {
  const requestedType = String(options.type || 'auto').toLowerCase();
  const format =
    requestedType === 'auto'
      ? detectFormat(content, options.fileName || '')
      : requestedType;

  let core;
  if (format === 'dockerfile') {
    core = auditDockerfile(content);
  } else if (format === 'k8s') {
    core = auditK8sDocuments(parseYamlDocuments(content));
  } else if (format === 'compose') {
    core = auditComposeDocuments(parseYamlDocuments(content));
  } else {
    throw new Error(`Unsupported container config type: ${format}`);
  }

  // Sort findings by severity DESC then line ASC
  const findings = [...core.findings].sort(
    (a, b) =>
      (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0) ||
      (a.line ?? 0) - (b.line ?? 0) ||
      a.ruleId.localeCompare(b.ruleId)
  );

  const summary = {
    critical: findings.filter((f) => f.severity === 'critical').length,
    high: findings.filter((f) => f.severity === 'high').length,
    medium: findings.filter((f) => f.severity === 'medium').length,
    info: findings.filter((f) => f.severity === 'info').length,
    total: findings.length,
  };

  const { score, grade } = computeSecurityScore(findings);

  return {
    format,
    fileName: options.fileName || format,
    stages: core.stages,
    score,
    grade,
    summary,
    findings,
    hardenedPatch: generateHardenedPatch(format),
  };
}

export function shouldFailGate(result, failOn = null) {
  if (!failOn) return false;
  const threshold = SEVERITY_RANK[String(failOn).toLowerCase()];
  if (!threshold) return false;
  return result.findings.some((f) => (SEVERITY_RANK[f.severity] ?? 0) >= threshold);
}

export function formatMarkdownReport(result) {
  const lines = [
    `## ContainerGuard Security & Layer Audit Report`,
    '',
    `- **Target:** \`${result.fileName}\` (\`${result.format}\`)`,
    `- **Security Score:** **${result.score}/100 (Grade ${result.grade})**`,
    `- **Findings:** ${result.summary.critical} Critical · ${result.summary.high} High · ${result.summary.medium} Medium · ${result.summary.info} Info`,
    '',
  ];

  if (result.findings.length === 0) {
    lines.push('No CIS security or layer-cache issues detected.');
  } else {
    lines.push('| Rule | Severity | Line | Scope | Issue |');
    lines.push('| :--- | :---: | ---: | :--- | :--- |');
    for (const f of result.findings) {
      lines.push(
        `| \`${f.ruleId}\` | **${f.severity.toUpperCase()}** | L${f.line} | \`${f.stage}\` | ${f.title} |`
      );
    }
  }

  lines.push('', '### Recommended Hardened Patch', '', '```yaml', result.hardenedPatch, '```');
  return lines.join('\n');
}

export const PRESETS = Object.freeze({
  leakyDockerfile: {
    labelEn: 'Leaky Root Node Dockerfile',
    labelZh: '高危 Root Node Dockerfile',
    type: 'dockerfile',
    content: `FROM node:latest
WORKDIR /app
ENV STRIPE_KEY=sk_live_demo_998877665544332211
RUN apt-get update && apt-get install -y build-essential sudo curl
RUN curl -fsSL https://example.com/install.sh | bash
COPY . .
RUN npm install
ADD https://example.com/config.tar.gz /app/config/
RUN chmod -R 777 /app
EXPOSE 3000
CMD ["node", "server.js"]
`,
  },
  hardenedDockerfile: {
    labelEn: 'Hardened Multi-Stage Dockerfile (0 High/Crit)',
    labelZh: '加固多阶段 Dockerfile（零高危）',
    type: 'dockerfile',
    content: `FROM node:22.12-alpine AS builder
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts
COPY . .
RUN npm run build && npm prune --omit=dev

FROM node:22.12-alpine AS runtime
WORKDIR /app
RUN addgroup -S -g 10001 appgroup && adduser -S -u 10001 -G appgroup appuser
COPY --from=builder --chown=appuser:appgroup /app/node_modules ./node_modules
COPY --from=builder --chown=appuser:appgroup /app/dist ./dist
COPY --from=builder --chown=appuser:appgroup /app/package.json ./package.json
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1
CMD ["node", "dist/server.js"]
`,
  },
  insecureK8s: {
    labelEn: 'Insecure K8s Deployment',
    labelZh: '高危 Kubernetes Deployment',
    type: 'k8s',
    content: `apiVersion: apps/v1
kind: Deployment
metadata:
  name: payments-api
spec:
  replicas: 2
  template:
    spec:
      hostNetwork: true
      volumes:
        - name: dockersock
          hostPath:
            path: /var/run/docker.sock
      containers:
        - name: api
          image: myorg/payments-api:latest
          securityContext:
            privileged: true
            allowPrivilegeEscalation: true
          env:
            - name: DATABASE_PASSWORD
              value: "super-secret-prod-pass-99"
`,
  },
  exposedCompose: {
    labelEn: 'Exposed DB docker-compose.yml',
    labelZh: '公网暴露数据库 docker-compose.yml',
    type: 'compose',
    content: `services:
  postgres:
    image: postgres:latest
    privileged: true
    ports:
      - "5432:5432"
    environment:
      POSTGRES_USER: admin
      POSTGRES_PASSWORD: hard_coded_db_password_123
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
`,
  },
});
