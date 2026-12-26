---
schema_version: 1
id: TASK-021
type: Task
name: "Inventory diff metadata changes for scripts, manifests and action catalog"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-021 — 盘点差异扩展：脚本属性、Manifest 元数据与 Action 目录变更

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
Evidence refs: latest `engineering/evidence/EVIDENCE-023.yaml`
Supersedes: none
Superseded by: none

## Objective

完善 TASK-020 的盘点快照差异，覆盖此前只比较状态/名称而遗漏的治理信息：
脚本的 policy 分类/原因、摘要/重复计数/可执行位变化；manifest 条目
expected_sha256/reference/source/category/path/状态/实际摘要变化；Action 目录
元数据（风险、人工审批、自动执行、只读、Schema、超时等）变更字段。审计历史
只保存聚合计数，快照 diff API 返回有限详情与字段名，Dashboard 摘要展示新计数，
让本机脚本纳管和风险配置变更可追踪且不扩散脚本内容/凭据。

## Acceptance conditions

- AC-1: `compute_inventory_diff` 保留 `scripts_added`/`scripts_removed`/
  `scripts_status_changed` 原有结构；新增 `scripts_metadata_changed`（同路径
  脚本在 `policy_category`、`policy_reason`、`sha256`、`duplicate_count`、
  `executable` 上的变化，含 `path`、`fields`、`from`/`to`）；
  `manifest_changed` 比较 `status`、`actual_sha256`、`expected_sha256`、
  `reference`、`source`、`category`、`path`；新增 `action_catalog_changed`
  记录同名 Action 的 `changed_fields`（仅字段名，不复制 Schema 值）；
  summary 增加 `scripts_metadata_changed`/`action_catalog_changed` 计数并纳入
  `changed` 判定；旧快照缺少字段时安全使用 `None` 比较。
- AC-2: `machine_inventory_reported` 审计事件只新增上述聚合计数（不写入脚本
  路径、字段值、argv、Schema 或密钥）；`GET /inventory/diff` 在授权范围内返回
  新增差异详情；上传响应 `inventory_changes` 包含新增详情与 summary。
- AC-3: Dashboard 历史表格摘要追加脚本元数据/manifest/Action 目录变更计数
  （保持旧事件兼容与 `首次上报`/`无变更` 语义）；静态/Node 断言更新，Chromium
  E2E 保持通过无 console error。
- AC-4: 测试覆盖脚本 policy/摘要/重复计数变化、manifest expected_sha256/
  reference/source/category 变化、Action catalog 风险/审批/Schema 字段变化、
  无变化/首次上报/旧快照兼容、审计摘要无路径/字段值/密钥。
- AC-5: README/操作文档/API 契约/任务/证据/完整 pytest/PostgreSQL 4 迁移幂等/
  浏览器 E2E/文档检查/Compose/EPE verify 同步并提交；审批缺失如实记录。

## Scope

- Target entities: `MOD-ORCHESTRATION`, `MOD-INCIDENT`, `MOD-DASHBOARD`, `TASK-021`
- ChangeSet: `CHANGE-021`
- Write scope: `README.md`, `docs/operations.md`, `docs/plans/TASK-021-inventory-diff-metadata.md`, `docs/plans/implementation/03-contracts/incident-api.md`, `src/aiops/machines.py`, `dashboard/app.js`, `tests/test_inventory_snapshots.py`, `tests/test_pack_and_dashboard.py`, `engineering/tasks/TASK-021.*`, `engineering/changesets/CHANGE-021.*`, `engineering/evidence/EVIDENCE-023.yaml`, `engineering/evidence/RUN-*/**`, `engineering/audit/events.jsonl`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`, `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`, `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline, `CONTRACT-INCIDENT-API` v1, `TASK-020` implemented, `AGENTS.md` current, `docs/plans/task-record.md` v2, `engineering/epe.yaml` schema-1

## Design notes (design → code)

- 在 `compute_inventory_diff` 内维护仅包含脱敏元数据的映射：
  `scripts` -> 属性字典，`manifest_scripts` -> action 属性字典，
  `action_catalog` -> 去掉 `machine_id` 的元数据字典。共同键逐一比较；
  Action 目录只记录差异字段名，避免将完整 Schema/描述复制进审计/差异接口。
- 审计事件 `inventory_changes` 继续使用 `changes["summary"]`，新增两个整数字段；
  不引入任何路径。差异 API 返回列表详情（视图权限由 machine_scope 控制）。
- Dashboard 对摘要文案追加 `变更` 细节：现有文本保留并追加
  ` meta X catalog Y`，便于最小改动；旧事件缺少新字段按 0 处理。
- 测试补充同路径脚本策略变化、manifest expected_sha256/reference 变化、
  Action catalog 风险/Schema 字段变化以及 summary/audit 安全断言。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `MOD-ORCHESTRATION` / diff semantics | `src/aiops/machines.py` | `tests/test_inventory_snapshots.py` |
| `MOD-INCIDENT` / audit summary + diff API | `src/aiops/machines.py` | `tests/test_inventory_snapshots.py` |
| `MOD-DASHBOARD` / history text | `dashboard/app.js` | `tests/test_pack_and_dashboard.py`, `tests/test_dashboard_browser.py` |

## Baseline / reproduction

Feature baseline at 2026-12-22T14:40:00Z UTC in
`/mnt/data/Projects/Systems/03_aiops` on HEAD `4e80be9` (clean worktree).
`compute_inventory_diff` compares scripts only by status, manifest entries
only by status/actual_sha256, and Action catalog only by action names; policy
category/reason/digest changes for ignored scripts, manifest expected hash or
reference changes, and Action risk/approval/schema changes are not reported.
Protected secret files were not read, printed, hashed into evidence, or
committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| Full pytest suite | `.venv/bin/pytest -q -o addopts='' --disable-warnings` (cwd repo root; 2026-12-22T14:38:24Z–14:38:30Z) | passed (exit 0; 106 passed, 3 skipped) | `data/full-pytest-task021.log` |
| Focused diff/snapshot/history/scope/dashboard tests | `.venv/bin/pytest -q -o addopts='' tests/test_inventory_snapshots.py tests/test_inventory_history.py tests/test_pack_and_dashboard.py tests/test_machine_scope.py --disable-warnings` (2026-12-22T14:38:30Z–14:38:32Z) | passed (exit 0; 13 passed; includes new metadata/manifest/catalog diff tests and audit redaction assertions) | `data/focused-task021.log` |
| Browser E2E | `PLAYWRIGHT_BROWSERS_PATH=... .venv/bin/pytest -q -o addopts='' tests/test_dashboard_browser.py --disable-warnings -s` (2026-12-22T14:38:32Z–14:38:36Z) | passed (exit 0; 1 passed; history table with change summary, no console error) | `data/browser-task021.log` |
| Ephemeral PostgreSQL migrations/API | docker `postgres:16-alpine`; `python -m aiops.migrate` with `postgres://`/`postgresql://` both `Applied 4 migration file(s)` (exit 0); `test_postgres_migration_and_api_integration` passed (2026-12-22T14:39:29Z–14:39:30Z) | passed (exit 0; 4 migrations idempotent) | `data/postgres-task021.log` |
| Real machine scripts | `AIOPS_SCRIPT_MANIFEST=$PWD/data/scripts-manifest.yaml .venv/bin/pytest -q -o addopts='' tests/test_machine_scripts_real.py --disable-warnings` (2026-12-22T14:39:20Z–14:39:26Z) | passed (exit 0; 1 passed) | `data/machine-real-task021.log` |
| Local real upload extended diff | local uvicorn on `data/aiops.db`; `aiops.machine_report --secret-scan --upload --emit-incidents` then query `/inventory/snapshots`, `/inventory/diff`, `/inventory/history`, `/actions` (2026-12-22T14:38:53Z–14:38:54Z) | expected upload exit 1 (runtime gap); uploaded; `snapshot_id=4`, snapshots total=4; summary `changed=false`, `scripts_metadata_changed=0`, `action_catalog_changed=0`; diff snapshot 3→4 `changed=false` with new empty detail lists; history latest summary matches and older 14 events remain readable; no paths/findings/fingerprints in latest summary/diff; 5 script-audit Incidents dedup; 21 Actions `inventory_report`; report counts 120/18/0/102/1/manifest_ok 21/catalog 21 | `data/local-onboarding-task021.log`, `data/local-diff-metadata-task021.json`, `data/local-task021-verify.json`, `data/local-machine-emit-task021.json` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . README.md SPEC.md docs/operations.md docs/plans/TASK-005-multi-user-multi-machine.md docs/plans/TASK-006-local-machine-onboarding.md docs/plans/TASK-007-script-audit-incidents.md docs/plans/TASK-008-local-script-dispositions.md docs/plans/TASK-009-machine-script-catalog.md docs/plans/TASK-010-masked-secret-scan.md docs/plans/TASK-011-incident-dashboard-disposition.md docs/plans/TASK-012-unreadable-duplicate-dispositions.md docs/plans/TASK-013-dashboard-browser-e2e.md docs/plans/TASK-014-machine-heartbeat.md docs/plans/TASK-015-machine-scoped-users.md docs/plans/TASK-016-railway-docker-lab-lanshi-dev.md docs/plans/TASK-017-dashboard-user-admin.md docs/plans/TASK-018-action-catalog-upload.md docs/plans/TASK-019-machine-inventory-history.md docs/plans/TASK-020-inventory-snapshots-diff.md docs/plans/TASK-021-inventory-diff-metadata.md docs/plans/implementation/08-decisions/ADR-002-multi-user-multi-machine.md docs/plans/implementation/08-decisions/README.md docs/plans/implementation/03-contracts/incident-api.md docs/plans/implementation/03-contracts/action-wrapper.md docs/plans/implementation/README.md migrations/README.md` | passed after final edit (exit 0; see log) | `data/docs-check-task021.log` |
| Compose config / whitespace | `POSTGRES_PASSWORD=x AIOPS_API_TOKEN=y AIOPS_CALLBACK_SECRET=z docker compose -f deploy/docker-compose.yml config`; `git diff --check` | passed (exit 0; no deployment) | recorded in this task record |
| EPE check / verify | `/home/lanshi/.local/bin/epe check --root . --task TASK-021`; `/home/lanshi/.local/bin/epe verify --root . TASK-021` | check blocked only by draft design owner approval (log); verify passed with pytest-suite RUN evidence | `data/epe-check-task021.txt`, `data/epe-verify-task021.txt`, latest `engineering/evidence/RUN-*/evidence.json` |

## Risks / open questions

- 差异详情中的脚本路径与旧报告字段属于机器范围可读数据，权限继续由既有 `machine_scope` 控制；审计历史仍只存聚合计数。
- 旧快照可能缺少新增元数据键，首次与新报告比较可能出现字段变化提示；这是可见性的预期代价。
- 实际 Railway/lab/lanshi-dev 远程连接与真实部署仍待仓库所有者提供信息，本轮不执行。
