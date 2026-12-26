---
schema_version: 1
id: TASK-024
type: Task
name: "Correlate inventory history events with snapshots and show diffs in Dashboard"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-024 — 盘点历史关联快照与 Dashboard 差异查看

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
Evidence refs: latest `engineering/evidence/EVIDENCE-026.yaml`
Supersedes: none
Superseded by: none

## Objective

打通盘点历史事件与快照差异的界面闭环：每次上传的平台审计事件增加
`snapshot_id`（纯数字标识，不含路径/密钥），Dashboard 机器详情的历史表格显示
快照列并为可关联事件提供“查看差异”按钮；点击后调用
`GET /inventory/diff?to_snapshot_id=<id>` 在页面内展示该次上报相对前一份快照
的差异 JSON（首次上报显示 `available:false`）。旧历史事件无 `snapshot_id` 时
保持兼容（显示 `-` 且无按钮），权限仍由 `machine_scope`/后端校验强制。

## Acceptance conditions

- AC-1: `record_inventory` 在同一事务中先创建/刷新快照，再写
  `machine_inventory_reported` 平台审计详情并附加 `snapshot_id`（整数）；返回
  结构不变；旧事件缺字段仍可读；审计事件仍只含聚合计数/摘要，不含脚本路径、
  findings、argv 或密钥。
- AC-2: Dashboard 机器详情历史表格增加 `Snapshot` 列；当事件
  `details.snapshot_id` 存在时显示数字及“查看差异”按钮（DOM/textContent，无
  innerHTML）；点击按钮调用 `/api/v1/machines/{id}/inventory/diff?to_snapshot_id=`
  并把结果 JSON 显示在 `#machine-diff`；打开新机器详情时重置为提示文本；加载
  失败显示错误消息；旧事件无按钮显示 `-`。
- AC-3: 测试覆盖上传响应/历史事件的 `snapshot_id` 一致且不含路径、历史分页、
  旧事件兼容；静态/Node 契约断言 `machine-diff`/按钮/URL；Chromium E2E 断言
  历史表显示快照 ID、点击按钮显示 `available:false`（首次上报）且无 console
  error。
- AC-4: 本机真实上传生成 `snapshot_id=6` 后查询历史最新事件含同一 `snapshot_id`、
  旧事件缺字段兼容；`/inventory/diff?to_snapshot_id=6` 返回 `changed=false`；
  5 个 script-audit Incident 保持去重、Actions 21、无敏感路径泄漏。
- AC-5: README/操作文档/API 契约/任务/证据/全量 pytest/真实机器/文档检查/
  Compose/临时 PostgreSQL 迁移/EPE verify 同步并提交；审批缺失如实记录。

## Scope

- Target entities: `MOD-ORCHESTRATION`, `MOD-INCIDENT`, `MOD-DASHBOARD`, `TASK-024`
- ChangeSet: `CHANGE-024`
- Write scope: `README.md`, `docs/operations.md`, `docs/plans/TASK-024-dashboard-snapshot-diff.md`, `docs/plans/implementation/03-contracts/incident-api.md`, `src/aiops/machines.py`, `dashboard/index.html`, `dashboard/app.js`, `tests/test_inventory_snapshots.py`, `tests/test_inventory_history.py`, `tests/test_pack_and_dashboard.py`, `tests/test_dashboard_browser.py`, `engineering/tasks/TASK-024.*`, `engineering/changesets/CHANGE-024.*`, `engineering/evidence/EVIDENCE-026.yaml`, `engineering/evidence/RUN-*/**`, `engineering/audit/events.jsonl`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`, `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`, `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline, `CONTRACT-INCIDENT-API` v1, `TASK-020` implemented, `TASK-021` implemented, `AGENTS.md` current, `docs/plans/task-record.md` v2, `engineering/epe.yaml` schema-1

## Design notes (design → code)

- 将快照创建与 flush 移到审计事件写入之前，事件 details 增加 `snapshot_id`；
  保留原有保留数清理与同一个 commit；对旧事件前端按字段是否存在处理。
- Dashboard 历史表新增一列显示快照 ID 或 `-`，并仅为存在 snapshot_id 的事件
  创建“查看差异”按钮；`loadMachineDiff` 用 `to_snapshot_id` 请求现有 diff API，
  复用 machine_scope 校验；`openMachine` 重置差异展示区域，不自动拉取。
- 无新后端端点/迁移；只用 `textContent` 渲染，避免 JSON 注入；测试更新历史表
  colspan 和浏览器 E2E 断言。
- 本机真实验证执行一次无 `--root` 的清单根上报（已有快照 5 条），检查新事件
  snapshot_id=6、diff 按 `to_snapshot_id=6` 返回 unchanged，Incident 去重。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `MOD-ORCHESTRATION` / event snapshot id | `src/aiops/machines.py` | `tests/test_inventory_snapshots.py`, `tests/test_inventory_history.py` |
| `MOD-DASHBOARD` / diff viewer | `dashboard/index.html`, `dashboard/app.js` | `tests/test_pack_and_dashboard.py`, `tests/test_dashboard_browser.py` |
| 文档/契约 | docs + `incident-api.md` | docs link check, local real upload log |

## Baseline / reproduction

Feature baseline at 2026-12-22T14:55:00Z UTC in
`/mnt/data/Projects/Systems/03_aiops` on HEAD `6d2c05b` (clean worktree).
Inventory history events have aggregate `inventory_changes` but no `snapshot_id`;
Dashboard has no snapshot column or diff viewer and users must manually compare
`/inventory/diff` responses. Protected secret files were not read, printed,
hashed into evidence, or committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| Full pytest suite | `.venv/bin/pytest -q -o addopts='' --disable-warnings` (cwd repo root; 2026-12-22T14:59:37Z–14:59:46Z) | passed (exit 0; 113 passed, 3 skipped) | `data/full-pytest-task024.log` |
| Focused history/snapshot/dashboard tests | `.venv/bin/pytest -q -o addopts='' tests/test_inventory_history.py tests/test_inventory_snapshots.py tests/test_pack_and_dashboard.py --disable-warnings` (2026-12-22T14:59:46Z–14:59:48Z) | passed (exit 0; 11 passed; includes history `snapshot_id` correlation and static diff viewer contract) | `data/focused-task024.log` |
| Browser E2E | `PLAYWRIGHT_BROWSERS_PATH=... .venv/bin/pytest -q -o addopts='' tests/test_dashboard_browser.py --disable-warnings -s` (2026-12-22T14:59:15Z–14:59:19Z) | passed (exit 0; 1 passed; history Snapshot column + “查看差异” shows first-snapshot diff `available:false`, no console error) | `data/browser-task024.log` |
| Real machine scripts | `AIOPS_SCRIPT_MANIFEST=$PWD/data/scripts-manifest.yaml .venv/bin/pytest -q -o addopts='' tests/test_machine_scripts_real.py --disable-warnings` (2026-12-22T14:59:48Z–14:59:53Z) | passed (exit 0; 1 passed) | `data/machine-real-task024.log` |
| Ephemeral PostgreSQL migrations/API | docker `postgres:16-alpine`; both URL forms `Applied 4 migration file(s)` exit 0; migration/API integration passed (2026-12-22T14:59:56Z–14:59:57Z) | passed (exit 0) | `data/postgres-task024.log` |
| Local real upload/history/diff correlation | local uvicorn on `data/aiops.db`; `.venv/bin/python -m aiops.machine_report --machine-id lanshi-ms-7d99 --machine-registry data/machines.yaml --policy data/scripts-inventory-policy.yaml --output data/local-machine-report-task024.json --secret-scan --upload --emit-incidents --api-url http://127.0.0.1:18090 --api-token-env AIOPS_API_TOKEN` then query history/diff/actions (2026-12-22T14:59:19Z–14:59:20Z) | expected upload exit 1 (runtime gap); uploaded `snapshot_id=6`; latest history event details has `snapshot_id=6` and no sensitive paths; history total=20, older 19 events remain readable without snapshot_id; `/inventory/diff?to_snapshot_id=6` available=true, to=6, changed=false; 5 script-audit Incidents created=0/deduplicated=5; Actions 21 inventory_report | `data/local-onboarding-task024.log`, `data/local-history-snapshot-task024.json`, `data/local-machine-emit-task024.json` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . README.md SPEC.md docs/operations.md docs/plans/TASK-005-multi-user-multi-machine.md docs/plans/TASK-006-local-machine-onboarding.md docs/plans/TASK-007-script-audit-incidents.md docs/plans/TASK-008-local-script-dispositions.md docs/plans/TASK-009-machine-script-catalog.md docs/plans/TASK-010-masked-secret-scan.md docs/plans/TASK-011-incident-dashboard-disposition.md docs/plans/TASK-012-unreadable-duplicate-dispositions.md docs/plans/TASK-013-dashboard-browser-e2e.md docs/plans/TASK-014-machine-heartbeat.md docs/plans/TASK-015-machine-scoped-users.md docs/plans/TASK-016-railway-docker-lab-lanshi-dev.md docs/plans/TASK-017-dashboard-user-admin.md docs/plans/TASK-018-action-catalog-upload.md docs/plans/TASK-019-machine-inventory-history.md docs/plans/TASK-020-inventory-snapshots-diff.md docs/plans/TASK-021-inventory-diff-metadata.md docs/plans/TASK-022-manifest-scan-roots.md docs/plans/TASK-023-action-preflight-validation.md docs/plans/TASK-024-dashboard-snapshot-diff.md docs/plans/implementation/08-decisions/ADR-002-multi-user-multi-machine.md docs/plans/implementation/08-decisions/README.md docs/plans/implementation/03-contracts/incident-api.md docs/plans/implementation/03-contracts/action-wrapper.md docs/plans/implementation/README.md migrations/README.md` | passed after final edit (exit 0; see log) | `data/docs-check-task024.log` |
| Compose config / whitespace | `POSTGRES_PASSWORD=x AIOPS_API_TOKEN=y AIOPS_CALLBACK_SECRET=z docker compose -f deploy/docker-compose.yml config`; `git diff --check` | passed (exit 0; no deployment) | recorded in this task record |
| EPE check / verify | `/home/lanshi/.local/bin/epe check --root . --task TASK-024`; `/home/lanshi/.local/bin/epe verify --root . TASK-024` | check blocked only by draft design owner approval (log); verify passed with pytest-suite RUN evidence | `data/epe-check-task024.txt`, `data/epe-verify-task024.txt`, latest `engineering/evidence/RUN-*/evidence.json` |

## Risks / open questions

- 差异包含授权机器读者可见的脚本相对信息/路径，沿用 `machine_scope`；审计事件只新增整数 snapshot_id，无敏感值。
- 旧历史事件无 snapshot_id 时无法直接跳转差异，仍可通过 `/inventory/history` 的 summarize 查看；新事件才提供按钮。
- Railway 真实部署、lab/lanshi-dev 远程连接与密钥仍未提供，本轮未执行。
