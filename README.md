# ContainerGuard

**Zero-Upload Dockerfile, Kubernetes YAML & Docker Compose CIS Security & Layer-Cache Auditor**

- **Zero External npm Runtime Dependencies** (pure Node.js 20+ ESM)
- **Zero External CDNs / Zero Network Uploads** (`docs/index.html` runs 100% browser-local)
- **18 Real CIS Benchmark & Layer-Cache Rules** (`DK001–DK010` + `K8S001–K8S008`)
- **Multi-Stage Aware** (a `USER` in a `builder` stage never fools final runtime-stage root detection!)
- **Fail-Closed CI Gate** (`--fail-on critical|high|medium|info` exits with code `2`)

## Rule Catalog (18 Rules)

### Dockerfile (`DK001–DK010`)
| Rule | Severity | What It Catches |
| :--- | :---: | :--- |
| `DK001` | Critical | Final runtime stage runs as `root` (missing non-root `USER` or `USER root/0`) |
| `DK002` | High | Unpinned base image (`:latest` or missing tag/digest; ignores `scratch` & stage aliases) |
| `DK003` | Critical | Remote script piped to shell (`curl ... \| sh`, `wget ... \| bash`) in `RUN` |
| `DK004` | Critical | Hardcoded secret/key/password in `ENV` or `ARG` (persists in image history) |
| `DK005` | High | `apt-get install` missing `--no-install-recommends` or `rm -rf /var/lib/apt/lists/*`, or `apk add` missing `--no-cache` |
| `DK006` | Medium | `ADD` used instead of `COPY` |
| `DK007` | High | `COPY . .` before dependency install (`npm ci`/`pip install`/etc.), breaking Docker layer cache |
| `DK008` | Medium | Missing `HEALTHCHECK` in final runtime stage |
| `DK009` | High | `chmod 777` or `sudo` installed in container |
| `DK010` | Info | Single-stage build containing dev/compiler tooling (recommend multi-stage slim/distroless) |

### Kubernetes YAML & Docker Compose (`K8S001–K8S008`)
| Rule | Severity | What It Catches |
| :--- | :---: | :--- |
| `K8S001` | Critical | `privileged: true` or `allowPrivilegeEscalation: true` |
| `K8S002` | Critical | `hostNetwork`/`hostPID`/`hostIPC: true`, Compose `network_mode: host`, or `/var/run/docker.sock` mount |
| `K8S003` | High | Missing `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, or `capabilities.drop: ["ALL"]` |
| `K8S004` | High | Missing CPU/memory `resources.limits` or `resources.requests` |
| `K8S005` | High | Unpinned container image (`:latest` or missing tag/digest) |
| `K8S006` | Critical | Plaintext secret value in `env:` / `environment:` instead of `secretKeyRef` or `${VAR}` |
| `K8S007` | Medium | Missing `livenessProbe`/`readinessProbe` (K8s) or `healthcheck` (Compose) |
| `K8S008` | High | Compose DB/cache port (`5432`/`3306`/`6379`/`27017` etc.) bound to `0.0.0.0` |

## CLI Usage

```bash
# Audit Dockerfile (fail CI with exit code 2 on High or Critical)
node bin/containerguard.mjs audit Dockerfile --fail-on high

# Output JSON or PR-ready Markdown report
node bin/containerguard.mjs audit deploy.yaml --type k8s --json
node bin/containerguard.mjs audit docker-compose.yml --type compose --md
```

## Run Tests

```bash
npm run sync-docs && npm test
```

## License

MIT — see [LICENSE](./LICENSE).
