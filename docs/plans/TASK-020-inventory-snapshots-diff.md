---
schema_version: 1
id: TASK-020
type: Task
name: "Versioned machine inventory snapshots and diff"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-020 — 机器盘点快照版本化与差异比较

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
Evidence refs: latest `engineering/evidence/EVIDENCE-022.yaml`
Supersedes: none
Superseded by: none

## Objective

在盘点历史聚合事件之外保存最近有限份机器盘点报告快照，并基于相邻/指定
快照计算纳管变化：新增/移除脚本、脚本状态变化、manifest Action 变化、
Action 目录变化、计数变化与 runtime/脱敏扫描翻转；上传响应返回
`snapshot_id` 与 `inventory_changes`，审计事件只保存聚合变更计数；新增
`/inventory/snapshots`、`/inventory/snapshots/{id}`、`/inventory/diff` API；
Dashboard 历史上报表格显示变更摘要，持续追踪本机脚本纳管进展。

## Acceptance conditions

- AC-1: 新增 `MachineInventorySnapshot` 模型与幂等 PostgreSQL 迁移
  `0004_machine_inventory_snapshots.sql`；每次盘点上传保存快照（含
  `report_sha256`、counts、policy_categories、uploaded_by、generated_at、
  received_at、report），每台机器最多保留 `SNAPSHOT_RETENTION=20` 份（淘汰
  更旧记录）；SQLite 自动建表兼容既有本地 DB。
- AC-2: `compute_inventory_diff(previous, current)` 返回新增/移除脚本路径、
  状态变化、manifest 新增/移除/变更、Action 目录新增/移除、counts 变化、
  runtime_ok/masked_scan_ok 翻转及 summary；无既有盘点时返回
  `available=false/first_report=true`（已有最新盘点则以其为基线）；上传响应增加 `snapshot_id` 与
  `inventory_changes`；`machine_inventory_reported` 审计事件只增加聚合
  `inventory_changes`（无脚本路径/findings/argv/密钥）。
- AC-3: 新增 API（均遵循 `machine_scope` 403 与未知机器 404）：
  `GET /api/v1/machines/{id}/inventory/snapshots?limit=&offset=`（limit 1–100，
  倒序 items/snapshots/total/limit/offset，不返回完整 report）；
  `GET /api/v1/machines/{id}/inventory/snapshots/{snapshot_id}`（返回 summary
  与 inventory）；`GET /api/v1/machines/{id}/inventory/diff?from_snapshot_id=&to_snapshot_id=`
  （默认当前最新与上一份；缺省/非法/不存在快照返回明确 404 或 422；无历史
  快照时 for current 返回 available=false 或 404）。
- AC-4: Dashboard 盘点历史表格根据 `details.inventory_changes` 显示
  `首次上报`/`变更 +新增/-移除 status N counts M`/`无变更`；静态与 Node
  测试覆盖；Chromium E2E 断言首次上报表述正确且无 console error。
- AC-5: 测试覆盖快照分页/详情/diff/保留上限`SNAPSHOT_RETENTION`/范围隔离/
  API 422/404、manifest/scripts/catalog 变化差异、PostgreSQL 迁移文件及临时
  PostgreSQL 4 迁移幂等集成；本机真实上传新增快照，验证 counts/action_catalog/
  masked findings/runtime/incident 去重与无路径泄漏；文档/契约/任务/证据/
  完整 pytest/文档检查/Compose/EPE verify 并提交，审批缺失如实记录。

## Scope

- Target entities: `MOD-ORCHESTRATION`, `MOD-INCIDENT`, `MOD-DASHBOARD`, `TASK-020`
- ChangeSet: `CHANGE-020`
- Write scope: `README.md`, `docs/operations.md`, `docs/plans/TASK-020-inventory-snapshots-diff.md`, `docs/plans/implementation/03-contracts/incident-api.md`, `migrations/README.md`, `migrations/postgres/0004_machine_inventory_snapshots.sql`, `src/aiops/models.py`, `src/aiops/machines.py`, `src/aiops/api.py`, `dashboard/app.js`, `tests/test_inventory_snapshots.py`, `tests/test_persistence.py`, `tests/test_pack_and_dashboard.py`, `tests/test_dashboard_browser.py`, `engineering/tasks/TASK-020.*`, `engineering/changesets/CHANGE-020.*`, `engineering/evidence/EVIDENCE-022.yaml`, `engineering/evidence/RUN-*/**`, `engineering/audit/events.jsonl`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`, `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`, `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline, `CONTRACT-INCIDENT-API` v1, `TASK-019` implemented, `AGENTS.md` current, `docs/plans/task-record.md` v2, `engineering/epe.yaml` schema-1

## Design notes (design → code)

- 新表保存最近 20 份报告；每次上传新增快照并在同一事务中删除超出保留数的
  最旧记录。`report_sha256` 为规范化 JSON 摘要，便于比对与审计追溯。
- `compute_inventory_diff` 只从已有脱敏报告字段计算；不在审计详情写入路径，
  仅 summary 计数。上传响应包含完整 diff（脚本路径列表）供已授权客户端查看。
- `get_inventory_diff` 默认比较最新快照与第二新快照；显式 `to_snapshot_id`
  或 `from_snapshot_id` 必须属于当前机器；无 from 时返回
  `available=false`；机器无任何快照时 404。
- Dashboard 只在已有历史表格摘要单元格追加变更文案；依赖上传时写入的
  `inventory_changes` 聚合摘要，旧事件缺字段显示原摘要不变。
- 本机历史事件早于快照表；本机已有最新盘点报告，所以升级后第一次上传以旧报告
  为基线（`available=true, changed` 视差异而定），后续上传验证 `无变更`/diff；
  新机器首次上传才出现 `首次上报`。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `MOD-ORCHESTRATION` / snapshots + diff | `src/aiops/models.py`, `src/aiops/machines.py` | `tests/test_inventory_snapshots.py`, `tests/test_persistence.py` |
| `MOD-INCIDENT` / API | `src/aiops/api.py` | `tests/test_inventory_snapshots.py` |
| `MOD-DASHBOARD` / change suffix | `dashboard/app.js` | `tests/test_pack_and_dashboard.py`, `tests/test_dashboard_browser.py` |
| 迁移 | `migrations/postgres/0004_machine_inventory_snapshots.sql` | ephemeral PostgreSQL 4-migration integration |
| 本机真实上传 | local `aiops.machine_report` + history/snapshots/diff API | local artifacts |

## Baseline / reproduction

Feature baseline at 2026-12-22T14:30:00Z UTC in
`/mnt/data/Projects/Systems/03_aiops` on HEAD `b1dc6f2` (clean worktree).
Inventory history exposes only aggregate audit events; each upload overwrites
the single `machine_inventories` row, so previous reports and change diffs
are not retained. Protected secret files were not read, printed, hashed into
evidence, or committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| Focused snapshot/history/scope/reporting/dashboard/persistence tests | `.venv/bin/pytest -q -o addopts='' tests/test_inventory_snapshots.py tests/test_inventory_history.py tests/test_persistence.py tests/test_machine_scope.py tests/test_machine_reporting.py tests/test_pack_and_dashboard.py --disable-warnings` (2026-12-22T14:32:49Z–14:32:51Z) | passed (exit 0; 30 passed, 1 skipped; PostgreSQL integration env-gated) | `data/focused-task020.log` |
| Full pytest suite | `.venv/bin/pytest -q -o addopts='' --disable-warnings` (cwd repo root; 2026-12-22T14:32:42Z–14:32:49Z) | passed (exit 0; 105 passed, 3 skipped) | `data/full-pytest-task020.log` |
| Browser E2E | `PLAYWRIGHT_BROWSERS_PATH=... .venv/bin/pytest -q -o addopts='' tests/test_dashboard_browser.py --disable-warnings -s` (2026-12-22T14:32:51Z–14:32:54Z) | passed (exit 0; 1 passed; new machine first upload shows `首次上报`, no console error) | `data/browser-task020.log` |
| Real machine scripts | `AIOPS_SCRIPT_MANIFEST=$PWD/data/scripts-manifest.yaml .venv/bin/pytest -q -o addopts='' tests/test_machine_scripts_real.py --disable-warnings` (2026-12-22T14:34:28Z–14:34:35Z) | passed (exit 0; 1 passed) | `data/machine-real-task020.log` |
| Ephemeral PostgreSQL migrations/API | docker `postgres:16-alpine`; `python -m aiops.migrate` with `postgres://` then `postgresql://` both `Applied 4 migration file(s)` (exit 0); `test_postgres_migration_and_api_integration` passed (2026-12-22T14:32:40Z–14:32:42Z) | passed (exit 0; idempotent 4 migrations incl. `machine_inventory_snapshots`) | `data/postgres-task020.log` |
| Local real snapshot upload/history/diff | local uvicorn on `data/aiops.db`; two uploads at 2026-12-22T14:30:13Z then one at 14:31:22Z; queried `/inventory/snapshots`, `/inventory/snapshots/3`, `/inventory/diff`, `/inventory/history` | expected upload exit 1 (runtime gap); uploaded; snapshots total=3, ids 1/2/3; final CLI upload returned `snapshot_id=3`, `inventory_changes.available=true`, `changed=false,first_report=false`; diff from snapshot 2→3 `changed=false`; snapshot 3 detail has full report counts scanned=120 managed=18 unmanaged=0 ignored=102 unreadable=1 manifest_ok=21, action_catalog_count=21; history newest 3 entries have aggregate change summaries, older events remain readable without the field; no sensitive paths/fingerprints in snapshots/diff/history; 5 script-audit Incidents `created=0,deduplicated=5`; Actions 21 inventory_report | `data/local-onboarding-task020.log`, `data/local-inventory-snapshots-task020.json`, `data/local-history-check-task020.json`, `data/local-machine-emit-task020-run3.json` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . README.md SPEC.md docs/operations.md docs/plans/TASK-005-multi-user-multi-machine.md docs/plans/TASK-006-local-machine-onboarding.md docs/plans/TASK-007-script-audit-incidents.md docs/plans/TASK-008-local-script-dispositions.md docs/plans/TASK-009-machine-script-catalog.md docs/plans/TASK-010-masked-secret-scan.md docs/plans/TASK-011-incident-dashboard-disposition.md docs/plans/TASK-012-unreadable-duplicate-dispositions.md docs/plans/TASK-013-dashboard-browser-e2e.md docs/plans/TASK-014-machine-heartbeat.md docs/plans/TASK-015-machine-scoped-users.md docs/plans/TASK-016-railway-docker-lab-lanshi-dev.md docs/plans/TASK-017-dashboard-user-admin.md docs/plans/TASK-018-action-catalog-upload.md docs/plans/TASK-019-machine-inventory-history.md docs/plans/TASK-020-inventory-snapshots-diff.md docs/plans/implementation/08-decisions/ADR-002-multi-user-multi-machine.md docs/plans/implementation/08-decisions/README.md docs/plans/implementation/03-contracts/incident-api.md docs/plans/implementation/03-contracts/action-wrapper.md docs/plans/implementation/README.md migrations/README.md` | passed after final edit (exit 0; see log) | `data/docs-check-task020.log` |
| Compose config / whitespace | `POSTGRES_PASSWORD=x AIOPS_API_TOKEN=y AIOPS_CALLBACK_SECRET=z docker compose -f deploy/docker-compose.yml config`; `git diff --check` | passed (exit 0; no deployment) | recorded in this task record |
| EPE check / verify | `/home/lanshi/.local/bin/epe check --root . --task TASK-020`; `/home/lanshi/.local/bin/epe verify --root . TASK-020` | check blocked only by draft design owner approval (log); verify passed with pytest-suite RUN evidence | `data/epe-check-task020.txt`, `data/epe-verify-task020.txt`, latest `engineering/evidence/RUN-*/evidence.json` |

## Risks / open questions

- 快照保存完整报告 JSON（不含密钥值但含盘点路径与脱敏凭据 finding 元数据），
  访问控制沿用机器 `machine_scope`；每台机器仅保留最近 20 份，未实现外部
  长期归档。
- 首次升级后本地 DB 的快照表为空，旧审计历史仍在但无法与旧报告做 diff；
  需首次新上传后建立基线。
- 真实 Railway 部署与 `lab`/`lanshi-dev` 仍待所有者提供地址/密钥，本轮未执行。
