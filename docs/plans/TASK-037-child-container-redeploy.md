---
schema_version: 1
id: TASK-037
type: feature
name: "Rebuild and redeploy child agent containers on lanshi-dev and lab"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-037 — 子容器重新构建并部署到 lanshi-dev 与 lab

Owner: dsh-pi
Protocol: v2
Type: feature
Tier: T2
Tooling: repo-native (client=DeepSeek Harness dsh-pi, date=2026-12-24)
Risk: low
Design status: approved (repository owner explicit instruction in session, 2026-12-25; no EPE signature)
Implementation: implemented
Verification: passed (deployment/container checks and pytest; EPE check blocked by pre-existing architecture gate)
Evidence: unknown
Evidence refs: latest `engineering/evidence/EVIDENCE-038.yaml`
Supersedes: none
Superseded by: none

## Objective

按仓库当前 HEAD 重新构建子容器镜像，并将常驻子容器重新部署到 `lanshi-dev`（本机）
与 `lab`（`ssh lab-frp`），验证两台机器上报、心跳、隔离配置与容器安全边界。

## Acceptance conditions

- AC-1: 从当前 HEAD 构建子容器镜像 `unified-aiops-agent:local-task037`，
  包含当前 `machine_agent`/`runtime_binding` 源码。
- AC-2: `lanshi-dev` 与 `lab` 的本地 Compose 更新到新镜像并成功重建常驻容器；
  `running`、`restart=unless-stopped`、`read_only`、`cap_drop ALL`、
  `no-new-privileges`、healthcheck disabled、`json-file` 日志轮转 10m×3。
- AC-3: 两台容器 `/config` 仅含 `scripts-manifest.yaml` 与
  `scripts-inventory-policy.yaml`，不挂载父密钥/`agent.env`，不挂 Docker socket。
- AC-4: 两台主机首轮均上报 `report` + `heartbeat` online：
  - `lanshi-dev`: snapshot 123；120 scanned / 18 managed / 0 unmanaged /
    102 ignored / 1 unreadable / manifest_ok 21 / catalog 21 / masked 4 /
    runtime uncovered 3；incidents `created=0, deduplicated=7`
  - `lab`: snapshot 124；39 scanned / 5 managed / 0 unmanaged /
    34 ignored / 0 unreadable / manifest_ok 7 / catalog 7 / masked 3 /
    runtime uncovered 1；incidents `created=0, deduplicated=3`
  约 2 分钟后观察到第二周期心跳且日志无 `*_error` 事件、无 Token 值。
- AC-5: 记录脱敏检查 JSON/日志，运行文档检查与 EPE verify，提交仅包含
  任务声明文件；不修改主机脚本、不执行脚本或高风险 Action、不修改既有
  Incidents。

## Scope

- Target entities: `MOD-ORCHESTRATION`, `TASK-025`, `TASK-037`
- ChangeSet: `CHANGE-037`
- Write scope: `docs/plans/TASK-037-child-container-redeploy.md`,
  `engineering/tasks/TASK-037.*`, `engineering/changesets/CHANGE-037.*`,
  `engineering/evidence/EVIDENCE-038.yaml`, `engineering/evidence/RUN-*/**`,
  `engineering/audit/events.jsonl`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`,
  `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`,
  `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`, `data/railway-parent.env`,
  `data/railway-owner.env`, `data/aiops-agent-worker.env`,
  `data/railway-notification-hub-vars.json`, `data/agent.env`,
  `data/docker-config/**`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline,
  `TASK-025` plan implemented, `AGENTS.md` current, `docs/plans/task-record.md`
  v2, `engineering/epe.yaml` schema-1

## Design notes (design → code)

- 复用既有 `deploy/Dockerfile` 与 `deploy/agent/entrypoint.sh`，镜像内不包含
  任何本机脚本、清单、密钥或 SSH key；构建上下文通过 `.dockerignore` 排除
  `data/`、环境文件与测试/文档。
- 两台主机继续使用各自未入库的本地 Compose（隔离的 `/config` 只读挂载、
  精确 roots 只读挂载、无 privileged、无 Docker socket、host/默认网络按既有
  环境），仅更新镜像标签并重建容器，不改动挂载、环境文件或主机脚本。
- `lab` 主机通过既有 `ssh lab-frp` 可达，镜像用 `docker save | gzip | ssh
  docker load` 传输，不推送公共镜像仓库。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `MOD-ORCHESTRATION` / child agent image | `deploy/Dockerfile`, `deploy/agent/entrypoint.sh`, `src/aiops/machine_agent.py` | docker build + container logs |
| `TASK-025` / child container deployment | host-local `agent.compose.local.yml`, lab `~/.config/aiops-agent/docker-compose.yml` | compose config/up + docker inspect |
| `TASK-037` / deployment evidence | `engineering/evidence/EVIDENCE-038.yaml`, this record | isolation/report checks + EPE verify |

## Baseline / reproduction

Feature baseline at 2026-12-24T04:30:00Z UTC in `/mnt/data/Projects/Systems/03_aiops`
on HEAD `98ff0e6` (clean worktree). Both existing child containers were running
the prior `unified-aiops-agent:local-task029` image and were rebuilt from
current HEAD as requested by the repository owner. Protected secret files and
Token values were not read into records, printed, or committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| Image build | `DOCKER_CONFIG=... docker build --network host -f deploy/Dockerfile -t unified-aiops-agent:local-task037 .` | passed (exit 0; image `sha256:a1f695b4a9c8...`, 230510303 bytes, current agent/runtime_binding sources) | `data/docker-build-task037.log` |
| lanshi-dev redeploy | `docker compose -f data/agent.compose.local.yml config`; `docker compose -f data/agent.compose.local.yml up -d --pull never` (2026-12-24T04:40Z) | passed (exit 0; container recreated with `unified-aiops-agent:local-task037`) | `data/agent-deploy-task037-local.log`, `data/agent-compose-task037-config.log` |
| lab redeploy | `docker save ... | gzip | ssh lab-frp 'gunzip | docker load'`; `ssh lab-frp 'cd /home/yangzs/.config/aiops-agent && docker compose config && docker compose up -d --pull never'` (2026-12-24T04:44Z) | passed (exit 0; image loaded; container recreated with `unified-aiops-agent:local-task037`) | `data/agent-image-load-task037-lab.log`, `data/agent-deploy-task037-lab.log` |
| Report/heartbeat | container `docker logs` after launch; periodic heartbeat capture; authenticated `GET /api/v1/machines/{id}` | passed (lanshi-dev snapshot 123 + 4 heartbeats, lab snapshot 124 + 2 heartbeats, both online; no `*_error` events; token not in logs) | `data/railway-lanshi-dev-daemon-task037.log`, `data/railway-lab-daemon-task037.log`, `data/railway-api-lanshi-dev-task037.json`, `data/railway-api-lab-task037.json`, `data/agent-deploy-check-task037.json` |
| Isolation/security | `docker inspect` + `docker exec ... ls /config` on both hosts; token output scan | passed (`running`, `unless-stopped`, `read_only`, `cap_drop ALL`, `no-new-privileges`, healthcheck `NONE`, json-file 10m×3, `/config` only manifest/policy, no parent/agent env, no Docker socket, token_in_output=false) | `data/local-agent-inspect-task037.json`, `data/lab-agent-inspect-task037.json`, `data/local-agent-isolation-task037.txt`, `data/lab-agent-isolation-task037.txt`, `data/local-agent-token-scan-task037.txt`, `data/lab-agent-token-scan-task037.txt` |
| Full pytest | `.venv/bin/pytest -q -o addopts='' --disable-warnings` (2026-12-24T04:48Z) | passed (exit 0; 174 passed, 3 skipped, 1 warning in 8.17s) | `data/full-pytest-task037.log` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . README.md SPEC.md docs/operations.md docs/plans/*.md` | passed after final edit (exit 0; see log) | `data/docs-check-task037.log` |
| EPE check / verify | `/home/lanshi/.local/bin/epe verify --root . TASK-037`; `/home/lanshi/.local/bin/epe check --root . --task TASK-037` | verify passed (exit 0; fresh RUN evidence under `engineering/evidence/RUN-*`); check blocked by pre-existing `EPE-ARCH-UNKNOWN` unassigned modules (`feishu.py`, `passwords.py`, `triage_worker.py`), not modified by this task | `data/epe-verify-task037.txt`, `data/epe-check-task037.txt`, `data/epe-graph-task037.log` |

## Risks / open questions

- `lab` 本轮报告 runtime uncovered 1（`/home/yangzs/actions-runner/UltraPhenoCards_agent/bin/runsvc.sh`
  来自新增用户 systemd unit `actions-runner-upc.service`，容器未挂载该路径），
  因此 `runtime_ok=false`；这是主机状态变化，不修改 lab 挂载/脚本，留给仓库
  所有者决定是否把该路径纳入只读挂载或 disposition。
- `lanshi-dev` 本地与 `lab` 本机 Compose 仍是未入库配置；容器以宿主机现有
  UID/GID 与非 root 方式运行，日志按 10m×3 轮转。
- `epe check` 当前 blocked：`epe graph build` 后暴露既有
  `EPE-ARCH-UNKNOWN`（`src/aiops/feishu.py`、`src/aiops/passwords.py`、
  `src/aiops/triage_worker.py` 未在 `engineering/epe.yaml` 的 module map
  中登记），不属于本次部署范围；`epe verify` 已通过。
- 未修改主机运维脚本、未执行任何脚本或高风险 Action；既有 script-audit
  Incidents 保持未处理。
