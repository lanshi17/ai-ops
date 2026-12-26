---
schema_version: 1
id: TASK-026
type: feature
name: "Local child agent container config and report/heartbeat loop"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-026 — 本地子容器配置与盘点/心跳循环（TASK-025 阶段 1）

Owner: dsh-pi
Protocol: v2
Type: feature
Tier: T2
Tooling: repo-native (client=DeepSeek Harness dsh-pi, date=2026-12-22)
Risk: medium
Design status: approved (repository owner explicit instruction in session, 2026-12-25; no EPE signature)
Implementation: implemented
Verification: passed (local checks; EPE design gate expected blocked)
Evidence: unknown
Evidence refs: latest `engineering/evidence/EVIDENCE-027.yaml`
Supersedes: none
Superseded by: none

## Objective

实现 TASK-025 计划阶段 1：本地子容器复用应用镜像，通过
`deploy/agent/` 示例配置以只读挂载本地清单/策略/roots/unit/cron 运行；
`aiops.machine_agent` 在容器内循环执行盘点/脱敏扫描/快照上报/Incident
去重与心跳，Token 来自本地 env 文件且永不输出；不执行主机脚本、不挂载
Docker socket、不使用 privileged。为后续 Railway PostgreSQL/母容器部署和
`lanshi-dev`/`lab` 子容器实机验证提供可测试的代码与配置。

## Acceptance conditions

- AC-1: `aiops.machine_agent` 支持 env/CLI 配置（机器 ID、API URL、Token
  环境变量名、manifest/policy/registry、报告/心跳间隔、请求超时、`--once`），
  非法配置/缺失 Token 返回 exit 2 JSON 错误且不打印 Token 值。
- AC-2: `run_report_cycle` 使用 `build_machine_report(roots=[])`（manifest
  roots 回退）+ `secret_scan=True`、上传并发出 script-audit Incident，
  输出脱敏事件（计数、catalog 数量、snapshot_id、变更 summary、Incident
  去重计数），无脚本路径/Token/findings；`run_heartbeat_cycle` 输出在线状态；
  `run_once` 先 report 后 heartbeat，任一失败 exit 1；`run_daemon` 启动先
  report+heartbeat，按间隔调度心跳/报告，SIGTERM/SIGINT 可干净停止。
- AC-3: 新增 `deploy/agent/entrypoint.sh`（exec python -m
  aiops.machine_agent）、`docker-compose.example.yml`（同镜像、只读根文件系统、
  tmpfs、cap_drop ALL、no-new-privileges、无 Docker socket/privileged、env_file
  本地 `data/agent.env`、只读挂载 data/systemd/cron/脚本 roots 示例）、
  `agent.env.example`（仅占位符）和 README；`deploy/Dockerfile` 复制并使
  agent entrypoint 可执行。
- AC-4: 单元/静态测试覆盖配置校验、事件脱敏（含 Token 错误消息脱敏）、
  上传/心跳失败、调度顺序、CLI、entrypoint 语法/权限、Dockerfile 复制与
  compose 安全配置；文档补充子容器使用与敏感边界。
- AC-5: 本机真实 `python -m aiops.machine_agent --once` 对本地 API 成功：
  事件 `report`/`heartbeat`，盘点 120/18/0/102/1、manifest_ok 21、
  catalog 21、masked findings 4、runtime 未覆盖 1、`snapshot_id=7`、
  Incidents `created=0,deduplicated=5`、心跳 online、历史关联 snapshot 7，
  输出无 Token/路径；不修改主机脚本或读取受保护文件。
- AC-6: 任务/变更记录、证据、全量 pytest、文档链接检查、Compose 配置、
  EPE verify 同步并提交；实际 Railway 部署/本机 Docker 启动仍按后续阶段执行。

## Scope

- Target entities: `MOD-ORCHESTRATION`, `MOD-INCIDENT`, `TASK-025`, `TASK-026`
- ChangeSet: `CHANGE-026`
- Write scope: `README.md`, `docs/operations.md`, `docs/plans/TASK-025-parent-child-container-plan.md`, `docs/plans/TASK-026-child-agent-container.md`, `src/aiops/machine_agent.py`, `deploy/Dockerfile`, `deploy/agent/**`, `tests/test_machine_agent.py`, `engineering/tasks/TASK-026.*`, `engineering/changesets/CHANGE-026.*`, `engineering/evidence/EVIDENCE-027.yaml`, `engineering/evidence/RUN-*/**`, `engineering/audit/events.jsonl`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`, `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`, `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline, `CONTRACT-INCIDENT-API` v1, `TASK-025` plan draft, `TASK-022` implemented, `TASK-023` implemented, `AGENTS.md` current, `docs/plans/task-record.md` v2, `engineering/epe.yaml` schema-1

## Design notes (design → code)

- 子容器 entrypoint 保持极薄：`deploy/agent/entrypoint.sh` 仅 `exec python
  -m aiops.machine_agent "$@"`；调度/信号/重试逻辑放入可单元测试的 Python
  模块，避免 shell 前台 sleep 延迟信号处理。
- `AgentConfig` 从环境变量/CLI 读取配置，Token 只在调用 API 时按变量名读取，
  不存入配置输出/日志；错误消息经 `redact_text` 并替换实际 Token 为
  `[REDACTED]`；事件输出只含聚合字段与 snapshot/incident 摘要。
- `run_report_cycle` 先 build（依赖 manifest `roots` 回退）、upload、emit
  incidents，上传成功但盘点有发现（`ok=false`）不算进程失败（exit 0），
  与现有本机 runtime 缺口场景一致；网络/API 错误返回 exit 1。
- daemon 用 monotonic 时钟计算下一个报告/心跳时间，`Event.wait(timeout)`
  等待并响应 SIGTERM/SIGINT；初始先报告再心跳，后续按各自间隔调度。
- Compose 示例以 `context: ../..` 构建同一 `deploy/Dockerfile`，只读挂载
  ../../data:/config:ro、systemd/cron 目录和示例脚本 roots；`read_only`、
  tmpfs、cap_drop ALL、no-new-privileges，不含端口/Docker socket/privileged。
- 本机真实 `--once` 通过本地 API 验证完整链路上报、事件输出、心跳、历史
  snapshot 关联；没有启动实际 Docker 容器（镜像构建仍需网络/PyPI，
  留待后续阶段/部署环境）。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `MOD-ORCHESTRATION` / agent loop | `src/aiops/machine_agent.py` | `tests/test_machine_agent.py`, local `--once` artifact |
| 子容器入口/镜像 | `deploy/agent/entrypoint.sh`, `deploy/Dockerfile` | `sh -n` test + Dockerfile static assertions |
| 子容器 Compose/环境/文档 | `deploy/agent/docker-compose.example.yml`, `deploy/agent/agent.env.example`, `deploy/agent/README.md` | compose YAML static test + `docker compose config` |
| 计划状态/文档 | `docs/plans/TASK-025-parent-child-container-plan.md`, `docs/operations.md`, `README.md` | docs link check |

## Baseline / reproduction

Feature baseline at 2026-12-22T23:15:00Z UTC in
`/mnt/data/Projects/Systems/03_aiops` on HEAD `19934d6` (clean worktree).
The parent image existed but had no child agent entrypoint/loop, no compose
example for per-machine read-only mounts, and report/heartbeat were run as
separate host CLI commands. Protected secret files were not read, printed,
hashed into evidence, or committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| Full pytest suite | `.venv/bin/pytest -q -o addopts='' --disable-warnings` (cwd repo root; 2026-12-22T15:29:38Z–15:29:47Z) | passed (exit 0; 120 passed, 3 skipped) | `data/full-pytest-task026.log` |
| Focused agent/report/heartbeat/scope tests | `.venv/bin/pytest -q -o addopts='' tests/test_machine_agent.py tests/test_machine_reporting.py tests/test_machine_heartbeat.py tests/test_machine_scope.py --disable-warnings` (2026-12-22T15:29:47Z–15:29:48Z) | passed (exit 0; 21 passed) | `data/focused-task026.log` |
| Real machine scripts | `AIOPS_SCRIPT_MANIFEST=$PWD/data/scripts-manifest.yaml .venv/bin/pytest -q -o addopts='' tests/test_machine_scripts_real.py --disable-warnings` (2026-12-22T15:29:48Z–15:29:55Z) | passed (exit 0; 1 passed) | `data/machine-real-task026.log` |
| Agent container compose config | `docker compose -f deploy/agent/docker-compose.example.yml config` with local untracked placeholder `data/agent.env` copied from example | passed (exit 0; rendered compose only contains placeholder token, no real secrets) | local check output |
| Local real `machine_agent --once` | local uvicorn on `data/aiops.db`; `AIOPS_MACHINE_ID=lanshi-ms-7d99 AIOPS_INCIDENT_API_URL=http://127.0.0.1:18091 AIOPS_SCRIPT_MANIFEST=$PWD/data/scripts-manifest.yaml AIOPS_SCRIPT_INVENTORY_POLICY=$PWD/data/scripts-inventory-policy.yaml AIOPS_API_TOKEN=<local temp> .venv/bin/python -m aiops.machine_agent --once` (2026-12-22T15:29:17Z–15:29:18Z) | exit 0; events `report`,`heartbeat`; counts 120/18/0/102/1, manifest_ok 21, catalog 21, runtime_uncovered 1, masked_findings 4, snapshot_id 7, incidents total=5/created=0/deduplicated=5; heartbeat/machine online; history latest snapshot_id=7; diff changed=false; no token/script paths in output | `data/local-agent-container-task026.log`, `data/local-agent-task026-events.jsonl`, `data/local-agent-task026-state.json` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . ...` (includes README, operations, TASK-025/026, deploy/agent/README and prior docs) | passed after final edit (exit 0; see log) | `data/docs-check-task026.log` |
| Compose parent config / whitespace | `POSTGRES_PASSWORD=x AIOPS_API_TOKEN=y AIOPS_CALLBACK_SECRET=z docker compose -f deploy/docker-compose.yml config`; `git diff --check` | passed (exit 0; no deployment) | recorded in this task record |
| EPE check / verify | `/home/lanshi/.local/bin/epe check --root . --task TASK-026`; `/home/lanshi/.local/bin/epe verify --root . TASK-026` | check blocked only by draft design owner approval (log); verify passed with pytest-suite RUN evidence | `data/epe-check-task026.txt`, `data/epe-verify-task026.txt`, latest `engineering/evidence/RUN-*/evidence.json` |

## Risks / open questions

- 子容器镜像构建/启动仍需可访问 PyPI 的 Docker 环境；本轮未在本沙箱内构建实际镜像（静态配置、entrypoint 语法和 Python 模块链路已验证）。
- Compose 示例只列出部分脚本 roots；实际 lanshi-dev/lab 本地副本必须按 manifest `roots` 添加全部只读挂载。
- `agent.env` 含驱动母容器鉴权的 Token；当前已 gitignore 在 `data/`，仍需文件权限 600 和本地 secret 管理。
- Railway 真实 PostgreSQL/母容器部署与 lab/lanshi-dev 容器实机接入仍是 TASK-025 后续阶段，本轮未执行外部云操作。
