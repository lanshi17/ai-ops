---
schema_version: 1
id: TASK-015
type: Task
name: "Per-user machine scope for multi-user fleet access"
design_status: draft
implementation_status: implemented
verification_status: passed
---

# TASK-015 — 用户机器范围授权（多用户多机器隔离）

Owner: dsh-pi
Protocol: v2
Type: feature
Tier: T3
Tooling: repo-native (client=DeepSeek Harness dsh-pi, date=2026-12-22)
Risk: high
Design status: draft (repository owner instruction requested continued iteration; T3 design approval pending)
Implementation: implemented
Verification: passed (local checks; EPE design gate expected blocked)
Evidence: unknown
Evidence refs: latest `engineering/evidence/EVIDENCE-017.yaml`
Supersedes: none
Superseded by: none

## Objective

为多用户多机器场景增加每用户机器范围（`machine_scope`）：管理员可在创建/更新用户
时指定允许的 machine_id 列表（空列表=全部机器）；`operator`/`viewer` 只能查看和
操作范围内机器的机器详情、脚本/Action 目录、盘点/心跳、Incident 与审计；`admin`
和部署服务 Token 保持全局；未设置范围的旧用户与既有测试行为不变。为后续 3–4 台
机器分配给协作者提供最小权限隔离。

## Acceptance conditions

- AC-1: `users` 增加 `machine_scope` 列表字段（machine_id 格式校验、去重、最多 64 项）；用户 API 创建/更新/响应与 `/auth/whoami` 暴露该字段；更新写平台审计；SQLite 兼容升级与 PostgreSQL `0003_machine_scope.sql` 幂等迁移通过。
- AC-2: 非管理员用户有非空范围时：`/machines` 只返回范围内机器；机器的详情、`/scripts`、`/actions`、`/inventory`（GET/POST）与 heartbeat 对范围外机器返回 403 `FORBIDDEN`；`admin`/service 全局；空范围继续全局；用户角色读写边界保持。
- AC-3: Incident 范围隔离：范围内用户创建 Incident 时必须解析到范围内机器（显式/按 target 自动解析；无法解析或范围外拒绝 403）；列表仅返回范围内机器 Incident；详情/时间线/审批及 ack/approve/reject/resolve/transition/execution/health-check/ai-diagnosis/approval-requests/approval-actions 对范围外 Incident 返回 403；审计查询只返回范围内事件；admin/service 全局；旧无 machine_id Incident 仅全局用户可见。
- AC-4: 正/负向测试覆盖 admin/operator/viewer/service、多机器范围、空范围、更新范围、未知/范围外机器、用户 Token actor 绑定及角色组合；完整旧套件与 PostgreSQL 迁移测试通过。
- AC-5: README/操作文档/API 契约/任务/证据/EPE verify 同步并提交；T3 设计审批缺失如实记录；不修改主机脚本或受保护文件。

## Scope

- Target entities: `MOD-CORE`, `MOD-INCIDENT`, `MOD-ORCHESTRATION`, `CONTRACT-INCIDENT-API`, `TASK-015`
- ChangeSet: `CHANGE-015`
- Write scope: `README.md`, `docs/operations.md`, `docs/plans/TASK-015-machine-scoped-users.md`, `docs/plans/implementation/03-contracts/incident-api.md`, `src/aiops/models.py`, `src/aiops/db.py`, `src/aiops/identity.py`, `src/aiops/schemas.py`, `src/aiops/machines.py`, `src/aiops/service.py`, `src/aiops/api.py`, `dashboard/app.js`, `migrations/README.md`, `migrations/postgres/0003_machine_scope.sql`, `tests/test_machine_scope.py`, `tests/test_persistence.py`, `engineering/tasks/TASK-015.*`, `engineering/changesets/CHANGE-015.*`, `engineering/evidence/EVIDENCE-017.yaml`, `engineering/evidence/RUN-*/**`, `engineering/audit/events.jsonl`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`, `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`, `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline, `CONTRACT-INCIDENT-API` v1, `ADR-002` draft, `TASK-014` implemented, `AGENTS.md` current, `docs/plans/task-record.md` v2, `engineering/epe.yaml` schema-1

## Design notes (design → code)

- `User.machine_scope` JSON 列表；`UserCreate/UserUpdate` 接受可选 `machine_scope`
  列表，`UserService` 统一转小写/去重/格式校验（最多 64），写入平台审计变更；
  `Principal` 携带 `machine_scope`；`/auth/whoami` 返回；`admin`/service Token 不
  受范围限制（全局管理角色），`viewer`/`operator` 非空范围受限。
- 统一范围辅助 `_machine_scope(principal)` / `_require_machine_access` /
  `_require_incident_access` 位于 API 层；机器列表在 API 层过滤；机器
  GET/scripts/actions/inventory/heartbeat/inventory POST 统一校范围；角色检查仍
  先于业务操作。
- `IncidentService.create_incident` 接受 `allowed_machine_ids` 在落库前解析并
  校验机器（范围外/无法解析返回 403）；`list_incidents` / `list_audit` 接受
  `machine_ids` 集合做 SQL 过滤；所有 Incident 读写路由调用范围检查后再执行。
- SQLite `ensure_sqlite_compatibility` 为既有 DB 增补 `users.machine_scope`；
  PostgreSQL `0003` 使用 `ALTER TABLE ... ADD COLUMN IF NOT EXISTS ... JSONB
  DEFAULT '[]'`，可重复执行；迁移测试计数更新为 3。
- Dashboard `loadWhoami` 在顶部显示用户机器范围提示；机器/Incident 列表由 API
  自动裁剪，无需前端隐藏逻辑。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `MOD-CORE` / user scope | `src/aiops/models.py`, `db.py`, `identity.py`, `schemas.py` | `tests/test_machine_scope.py`, `tests/test_persistence.py` |
| `MOD-INCIDENT` / scope enforcement | `src/aiops/api.py`, `src/aiops/service.py`, `machines.py` | `tests/test_machine_scope.py` |
| 迁移 | `migrations/postgres/0003_machine_scope.sql` | `tests/test_persistence.py` + Postgres integration |
| 文档/Dashboard | `README.md`, `docs/operations.md`, contract, `dashboard/app.js` | docs link check / browser-safe JS |

## Baseline / reproduction

Feature baseline at 2026-12-22T13:05:00Z UTC in
`/mnt/data/Projects/Systems/03_aiops` on HEAD `64a72f3` (clean worktree).
Database users have roles but no machine scope; any authenticated non-admin can
read/interact with all machines, incidents and audit rows. Protected secret
files were not read, printed, hashed into evidence, or committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| Full pytest suite | `.venv/bin/pytest -q -o addopts='' --disable-warnings` (cwd repo root; 2026-12-22T13:14:33Z–13:14:39Z) | passed (exit 0; 95 passed, 3 skipped) | `data/full-pytest-task015.log` |
| Focused scope/API/dashboard/persistence tests | `.venv/bin/pytest -q -o addopts='' tests/test_machine_scope.py tests/test_multi_user_machine.py tests/test_pack_and_dashboard.py tests/test_persistence.py tests/test_incident_api.py --disable-warnings` (2026-12-22T13:14:39Z–13:14:43Z) | passed (exit 0; 36 passed, 1 skipped; includes SQLite compatibility + migration file checks) | `data/focused-task015.log` |
| Real machine scripts | `AIOPS_SCRIPT_MANIFEST=$PWD/data/scripts-manifest.yaml .venv/bin/pytest -q -o addopts='' tests/test_machine_scripts_real.py --disable-warnings` (2026-12-22T13:14:43Z–13:14:51Z) | passed (exit 0; 1 passed) | `data/machine-real-task015.log` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . README.md SPEC.md docs/operations.md docs/plans/TASK-005-multi-user-multi-machine.md docs/plans/TASK-006-local-machine-onboarding.md docs/plans/TASK-007-script-audit-incidents.md docs/plans/TASK-008-local-script-dispositions.md docs/plans/TASK-009-machine-script-catalog.md docs/plans/TASK-010-masked-secret-scan.md docs/plans/TASK-011-incident-dashboard-disposition.md docs/plans/TASK-012-unreadable-duplicate-dispositions.md docs/plans/TASK-013-dashboard-browser-e2e.md docs/plans/TASK-014-machine-heartbeat.md docs/plans/TASK-015-machine-scoped-users.md docs/plans/implementation/08-decisions/ADR-002-multi-user-multi-machine.md docs/plans/implementation/08-decisions/README.md docs/plans/implementation/03-contracts/incident-api.md docs/plans/implementation/03-contracts/action-wrapper.md docs/plans/implementation/README.md migrations/README.md` | passed after final edit (exit 0; see log) | `data/docs-check-task015.log` |
| Compose config / whitespace | `POSTGRES_PASSWORD=x AIOPS_API_TOKEN=y AIOPS_CALLBACK_SECRET=z docker compose -f deploy/docker-compose.yml config`; `git diff --check` | passed (exit 0; no deployment) | recorded in this task record |
| EPE check / verify | `/home/lanshi/.local/bin/epe check --root . --task TASK-015`; `/home/lanshi/.local/bin/epe verify --root . TASK-015` | check blocked by draft T3 owner approval (log); verify passed with pytest-suite RUN evidence | `data/epe-check-task015.txt`, `data/epe-verify-task015.txt`, latest `engineering/evidence/RUN-*/evidence.json` |

## Risks / open questions

- T3 权限边界变更：`ADR-002`/`TASK-015` 仍为 draft，EPE 设计审批门禁预计 blocked；未伪造批准。
- 范围隔离作用于机器/Incident/审计；平台管理 API（用户/Token/机器写操作/平台审计）仍仅 admin 全局使用。
- 旧的无 `machine_id` Incident 对受限用户不可见，需按机器归属由 admin 管理；未配置范围的用户保持旧全局行为。
