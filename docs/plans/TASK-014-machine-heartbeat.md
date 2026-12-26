---
schema_version: 1
id: TASK-014
type: Task
name: "Machine heartbeat CLI for fleet liveness"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-014 — 机器心跳 CLI 与在线状态续期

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
Evidence refs: latest `engineering/evidence/EVIDENCE-016.yaml`
Supersedes: none
Superseded by: none

## Objective

为多机器统一管理提供轻量心跳续期工具：`aiops-machine-heartbeat` 使用环境变量
Bearer Token 调用 `POST /api/v1/machines/{id}/heartbeat`，只更新
`last_seen_at`/在线状态，不重扫脚本、不上传盘点、不创建 Incident；支持在每台机器
通过 cron/systemd timer 定期执行（文档提供命令，不在本机安装）。用本机真实
`data/aiops.db` 验证离线机器经心跳恢复 `online`，且既有 118 脚本/21 Actions/
5 Incident 保持不变。

## Acceptance conditions

- AC-1: 新模块/CLI `aiops-machine-heartbeat` 支持 `--machine-id`（或 `AIOPS_MACHINE_ID`）、`--api-url`（或 `AIOPS_INCIDENT_API_URL`）、`--api-token-env`（默认 `AIOPS_API_TOKEN`）、`--request-timeout`；POST `/api/v1/machines/{id}/heartbeat`，输出 `{ok, machine_id, status, last_seen_at, heartbeat}` JSON；Token 不出现在输出/错误中。
- AC-2: 退出码：0 心跳成功；1 API 拒绝/HTTP 错误；2 参数/环境缺失或传输配置错误。单元测试使用 MockTransport/替身断言 URL/method/auth/body、成功响应、401 错误、连接失败、空 Token、非法 machine_id 与 CLI 成功/失败路径。
- AC-3: 本机真实 `data/aiops.db` 中离线机器执行心跳后 API 返回 `online` 且 `last_seen_at` 更新；inventory/script counts/Actions/5 个 script-audit Incident/脱敏结果保持不变；保存临时 API 状态/日志 artifact；不修改主机脚本或受保护文件。
- AC-4: README/操作文档记录心跳用途、退出码、cron/systemd timer 示例（仅文档，不安装），任务/证据/完整 pytest/文档检查/Compose/EPE verify 同步并提交；审批缺失如实记录。

## Scope

- Target entities: `MOD-ORCHESTRATION`, `MOD-INCIDENT`, `TASK-014`
- ChangeSet: `CHANGE-014`
- Write scope: `README.md`, `docs/operations.md`, `docs/plans/TASK-014-machine-heartbeat.md`, `src/aiops/machine_heartbeat.py`, `pyproject.toml`, `tests/test_machine_heartbeat.py`, `engineering/epe.yaml`, `engineering/tasks/TASK-014.*`, `engineering/changesets/CHANGE-014.*`, `engineering/evidence/EVIDENCE-016.yaml`, `engineering/evidence/RUN-*/**`, `engineering/audit/events.jsonl`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`, `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`, `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline, `CONTRACT-INCIDENT-API` v1, `TASK-013` implemented, `AGENTS.md` current, `docs/plans/task-record.md` v2, `engineering/epe.yaml` schema-1

## Design notes (design → code)

- 新模块 `src/aiops/machine_heartbeat.py` 复用 `machine_report` 的
  `MACHINE_ID_RE`/`UploadError`/`MachineReportError` 语义；`send_machine_heartbeat`
  接受可选 `transport` 供测试；解析 HTTP 错误 body（code/message/status）并脱敏，
  不读取/输出 Token。
- CLI `heartbeat_main` 预校验 machine_id/timeout/token 环境后再构建客户端；成功后
  输出机器返回的 machine_id/status/last_seen_at；不调用 inventory/incident 端点。
- pyproject 增加 `aiops-machine-heartbeat` entrypoint；EPE 将新模块映射到
  `MOD-ORCHESTRATION`；文档提供 cron/systemd timer 命令示例，不自动安装。
- 本机真实验证启动临时本地 API（`data/aiops.db` + `data/machines.yaml`），确认机器
  从 offline 变 online，读取 scripts/actions/incidents 对比不变并保存 JSON/日志。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `MOD-ORCHESTRATION` / heartbeat | `src/aiops/machine_heartbeat.py`, `pyproject.toml` | `tests/test_machine_heartbeat.py` |
| `MOD-INCIDENT` / existing endpoint | `POST /api/v1/machines/{id}/heartbeat` | API tests + local verification |
| 文档 | `README.md`, `docs/operations.md` | docs link check |

## Baseline / reproduction

Feature baseline at 2026-12-22T12:58:00Z UTC in
`/mnt/data/Projects/Systems/03_aiops` on HEAD `d33bb0f` (clean worktree).
Dashboard real-data smoke showed `lanshi-ms-7d99` offline after heartbeat
exceeded 300 seconds because only inventory upload updates `last_seen_at`; no
standalone heartbeat CLI existed. Protected secret files were not read,
printed, hashed into evidence, or committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| Full pytest suite | `.venv/bin/pytest -q -o addopts='' --disable-warnings` (cwd repo root; 2026-12-22T13:01:36Z–13:01:41Z) | passed (exit 0; 91 passed, 3 skipped) | `data/full-pytest-task014.log` |
| Focused heartbeat/report/API/dashboard tests | `.venv/bin/pytest -q -o addopts='' tests/test_machine_heartbeat.py tests/test_machine_reporting.py tests/test_multi_user_machine.py tests/test_pack_and_dashboard.py --disable-warnings` (2026-12-22T13:01:42Z–13:01:44Z) | passed (exit 0; 24 passed) | `data/focused-task014.log` |
| Real machine scripts | `AIOPS_SCRIPT_MANIFEST=$PWD/data/scripts-manifest.yaml .venv/bin/pytest -q -o addopts='' tests/test_machine_scripts_real.py --disable-warnings` (2026-12-22T13:01:44Z–13:01:53Z) | passed (exit 0; 1 passed) | `data/machine-real-task014.log` |
| Local real heartbeat | local uvicorn on `data/aiops.db` + `data/machines.yaml`; `AIOPS_INCIDENT_API_URL=... AIOPS_MACHINE_ID=lanshi-ms-7d99 .venv/bin/python -m aiops.machine_heartbeat` (2026-12-22T13:01:14Z–13:01:15Z) | passed (exit 0); machine `offline`→`online`, `last_seen_at` updated, scripts total 118/managed 18, Actions 21, script-audit Incidents 5 all unchanged; command output `ok=true heartbeat=true status=online`; no token in output | `data/local-heartbeat-task014.log`, `data/local-heartbeat-task014.json`, `data/local-heartbeat-cli.json` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . README.md SPEC.md docs/operations.md docs/plans/TASK-005-multi-user-multi-machine.md docs/plans/TASK-006-local-machine-onboarding.md docs/plans/TASK-007-script-audit-incidents.md docs/plans/TASK-008-local-script-dispositions.md docs/plans/TASK-009-machine-script-catalog.md docs/plans/TASK-010-masked-secret-scan.md docs/plans/TASK-011-incident-dashboard-disposition.md docs/plans/TASK-012-unreadable-duplicate-dispositions.md docs/plans/TASK-013-dashboard-browser-e2e.md docs/plans/TASK-014-machine-heartbeat.md docs/plans/implementation/08-decisions/ADR-002-multi-user-multi-machine.md docs/plans/implementation/08-decisions/README.md docs/plans/implementation/03-contracts/incident-api.md docs/plans/implementation/03-contracts/action-wrapper.md docs/plans/implementation/README.md migrations/README.md` | passed after final edit (exit 0; see log) | `data/docs-check-task014.log` |
| Compose config / whitespace | `POSTGRES_PASSWORD=x AIOPS_API_TOKEN=y AIOPS_CALLBACK_SECRET=z docker compose -f deploy/docker-compose.yml config`; `git diff --check` | passed (exit 0; no deployment) | recorded in this task record |
| EPE check / verify | `/home/lanshi/.local/bin/epe check --root . --task TASK-014`; `/home/lanshi/.local/bin/epe verify --root . TASK-014` | check blocked only by draft design owner approval (log); verify passed with pytest-suite RUN evidence | `data/epe-check-task014.txt`, `data/epe-verify-task014.txt`, latest `engineering/evidence/RUN-*/evidence.json` |

## Risks / open questions

- CLI 需要外部调度（cron/systemd timer）持续运行；本任务仅提供命令与文档示例，不安装/修改本机定时任务。
- 心跳只证明控制面最近可见，不代表脚本/服务健康；脚本健康仍由盘点、runtime/secret 审计与 Incident 表达。
