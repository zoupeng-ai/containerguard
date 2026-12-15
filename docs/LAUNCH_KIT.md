# ContainerGuard — Launch & Distribution Kit

## Positioning

**ContainerGuard** is a 100% offline, zero-upload CIS Benchmark security and layer-cache auditor for **Dockerfiles**, **Kubernetes YAML manifests**, and **Docker Compose** files — shipped as both a zero-dependency Node.js CLI (`exit 2` CI gate) and a single-page zero-CDN bilingual (EN/ZH) browser workbench.

## Target Users & Pain Points

- **Backend / DevOps / Platform Engineers:** Catch root containers, `:latest` drift, baked-in `ENV`/`ARG` secrets, `COPY . .` cache invalidation, `privileged: true`, `/var/run/docker.sock` mounts, and `0.0.0.0:5432` DB exposure before merge — without uploading internal infrastructure configs to any SaaS scanner.
- **AI Coding Agent Users (Claude Code / Cursor / Codex):** Drop `containerguard audit Dockerfile --fail-on high` into a pre-commit or CI hook so AI-generated Dockerfiles and K8s manifests cannot ship `chmod 777`, `curl | bash`, or root containers.

## Ready-to-Use Short Copy (EN)

> **ContainerGuard** — Zero-upload Dockerfile, Kubernetes & Docker Compose CIS security + layer-cache auditor (MIT, 0 npm deps, 0 CDNs).
> Catches 18 high-impact container flaws (`DK001–DK010` + `K8S001–K8S008`) including multi-stage final-root leaks, `COPY . .` cache-busting, `curl | bash`, baked-in `ENV`/`ARG` secrets, `hostNetwork`/`docker.sock` mounts, missing resource limits, and `0.0.0.0` DB ports — and generates hardened multi-stage / K8s `securityContext` patches locally in your browser or CI (`exit 2`).

## Ready-to-Use Short Copy (ZH — V2EX / 掘金 / 即刻)

> 写了一个 100% 离线、零依赖的容器安全与镜像层缓存审计工具 **ContainerGuard**（MIT 开源，支持 Dockerfile / K8s YAML / Docker Compose）：
> - 18 条真实 CIS 与工程规则：自动识别多阶段构建最终 Stage 是否以 root 运行、`:latest` 未锁版本、`curl | bash`、`ENV/ARG` 硬编码密钥、`COPY . .` 破坏层缓存、`privileged: true`、挂载 `docker.sock`、以及 Compose 数据库端口暴露在 `0.0.0.0`（绕过 UFW）等高危坑；
> - 浏览器端纯本地运行，零外部 CDN、零上传；CLI 支持 `--fail-on high` 触发 `exit 2` 接入 CI / pre-commit 门禁，一键生成多阶段加固 Dockerfile 和 K8s `securityContext` 补丁。
