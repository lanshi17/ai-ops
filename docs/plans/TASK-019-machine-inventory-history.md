---
schema_version: 1
id: TASK-019
type: Task
name: "Machine inventory upload history API and dashboard view"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-019 — 机器盘点上传历史与 Dashboard 视图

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
Evidence refs: latest `engineering/evidence/EVIDENCE-021.yaml`
Supersedes: none
Superseded by: none

## Objective

在现有平台审计事件上提供机器盘点历史（无需新增表/迁移）：每次
`POST /machines/{id}/inventory` 的平台审计事件记录脱敏聚合摘要，新增
`GET /api/v1/machines/{id}/inventory/history` 按时间倒序分页返回该机器的盘点
上报记录；Dashboard 机器详情展示最近上报时间、操作者、盘点/runtime/secret/
Action 数量与 managed/scanned/unmanaged 摘要，便于持续追踪本机脚本纳管变化
与 Railway 中央控制面的历史审计。

## Acceptance conditions

- AC-1: `record_inventory` 写入 `machine_inventory_reported` 平台审计事件时包含脱敏聚合字段（ok/inventory_ok/generated_at/counts/policy_categories/unreadable_policy_categories/runtime_ok/runtime_uncovered_count/masked_scan_ok/masked_findings_count/masked_unreadable_count/unreadable_count/action_catalog_count/duplicate_groups/unreviewed_duplicate_groups），不含脚本路径、findings、argv、密钥；字段名避开平台脱敏敏感词避免聚合布尔值被 `[REDACTED]`；旧事件缺字段仍兼容。
- AC-2: 新增 `GET /api/v1/machines/{machine_id}/inventory/history?limit=&offset=`（limit 1–100、offset≥0），返回 `machine_id`、倒序 `items`/`events`、`total`、`limit`、`offset`；仅返回该机器 `machine_inventory_reported` 事件；未知机器 404；遵循既有 `machine_scope` 范围（范围外 403，范围内 viewer/operator 可读）；上传两次后历史包含两条且最新在前，分页/摘要字段正确，响应不含脚本内容/密钥。
- AC-3: Dashboard 机器详情新增“盘点上报历史”表格（`#machine-history-total`/`#machine-history-rows`），显示时间/操作者/生成时间/OK/runtime/secret/actions/counts 摘要；静态测试/Node 检查覆盖；Chromium E2E 断言种子机器详情显示 1 条历史记录及摘要，无 console error。
- AC-4: 本机真实报告上传后 `GET /inventory/history` 最新一条包含 `scanned=120/managed=18/unmanaged=0/ignored=102/unreadable=1/manifest_ok=21`、`action_catalog_count=21`、`masked_findings_count=4`、`runtime_uncovered_count=1`；/actions 仍 21 个、5 个 Incident 去重；不修改主机脚本/受保护文件。
- AC-5: README/操作文档/API 契约/任务/证据/完整 pytest/文档检查/Compose/EPE verify 并提交；EPE 审批缺失如实记录。

## Scope

- Target entities: `MOD-ORCHESTRATION`, `MOD-INCIDENT`, `MOD-DASHBOARD`, `TASK-019`
- ChangeSet: `CHANGE-019`
- Write scope: `README.md`, `docs/operations.md`, `docs/plans/TASK-019-machine-inventory-history.md`, `docs/plans/implementation/03-contracts/incident-api.md`, `src/aiops/machines.py`, `src/aiops/api.py`, `dashboard/index.html`, `dashboard/app.js`, `tests/test_inventory_history.py`, `tests/test_pack_and_dashboard.py`, `tests/test_dashboard_browser.py`, `engineering/tasks/TASK-019.*`, `engineering/changesets/CHANGE-019.*`, `engineering/evidence/EVIDENCE-021.yaml`, `engineering/evidence/RUN-*/**`, `engineering/audit/events.jsonl`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`, `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`, `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline, `CONTRACT-INCIDENT-API` v1, `CONTRACT-INCIDENT-API` v1, `TASK-018` implemented, `AGENTS.md` current, `docs/plans/task-record.md` v2, `engineering/epe.yaml` schema-1

## Design notes (design → code)

- 复用 `platform_audit_events` + `list_platform_events` 作为历史存储（action=`machine_inventory_reported`、resource_type=`machine`、resource_id=machine_id），不迁移数据库；审计事件详情只写聚合计数，不含 script paths/findings/schema/argv/secrets；扫描摘要字段使用 `masked_*` 中性命名，避免平台脱敏把布尔/计数键替换为 `[REDACTED]`。
- `MachineService.list_inventory_history` 先 `_get_machine`（未知 404），再调用 `list_platform_events` 过滤，返回 `machine_id` + `items`/`events`/`total`/`limit`/`offset`；API 路由复用 `_require_machine_access` 做机器范围校验。
- Dashboard `openMachine` 并行请求机器详情、脚本目录和历史；`renderMachineHistory` 用 DOM/textContent 渲染表格，错误仅显示在 `#machine-history-total`；静态/Node/浏览器 E2E 更新。
- 本机真实验证提交报告后查询历史并保存 artifact，验证 counts/action_catalog/secret/runtime 摘要与 5 Incident 去重。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `MOD-ORCHESTRATION` / audit history | `src/aiops/machines.py` | `tests/test_inventory_history.py`, `tests/test_machine_scope.py` |
| `MOD-INCIDENT` / API | `src/aiops/api.py` | `tests/test_inventory_history.py` |
| `MOD-DASHBOARD` / history table | `dashboard/index.html`, `dashboard/app.js` | `tests/test_pack_and_dashboard.py`, `tests/test_dashboard_browser.py` |

## Baseline / reproduction

Feature baseline at 2026-12-22T14:18:00Z UTC in
`/mnt/data/Projects/Systems/03_aiops` on HEAD `9119036` (clean worktree).
Each inventory upload writes a minimal platform audit event (ok/counts/
generated_at only); there is no history endpoint or Dashboard history view;
earlier local platform audit events have only those fields. Protected secret
files were not read, printed, hashed into evidence, or committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| Full pytest suite | `.venv/bin/pytest -q -o addopts='' --disable-warnings` (cwd repo root; 2026-12-22T14:21:53Z–14:22:00Z) | passed (exit 0; 101 passed, 3 skipped) | `data/full-pytest-task019.log` |
| Focused history/scope/dashboard/API tests | `.venv/bin/pytest -q -o addopts='' tests/test_inventory_history.py tests/test_machine_scope.py tests/test_pack_and_dashboard.py tests/test_multi_user_machine.py --disable-warnings` (2026-12-22T14:22:00Z–14:22:03Z) | passed (exit 0; 15 passed; includes redaction-safe masked_* assertions, pagination/404/403 scope) | `data/focused-task019.log` |
| Real machine scripts | `AIOPS_SCRIPT_MANIFEST=$PWD/data/scripts-manifest.yaml .venv/bin/pytest -q -o addopts='' tests/test_machine_scripts_real.py --disable-warnings` (2026-12-22T14:22:03Z–14:22:09Z) | passed (exit 0; 1 passed) | `data/machine-real-task019.log` |
| Browser E2E history table | `PLAYWRIGHT_BROWSERS_PATH=... .venv/bin/pytest -q -o addopts='' tests/test_dashboard_browser.py --disable-warnings -s` (2026-12-22T14:22:09Z–14:22:13Z) | passed (exit 0; 1 passed; machine detail shows `共 1 条盘点上报历史` and `scanned 3 / managed 1 / unmanaged 0`) | `data/browser-task019.log` |
| Local history verification | local uvicorn on `data/aiops.db`; `aiops.machine_report --secret-scan --upload --emit-incidents` then `GET /machines/lanshi-ms-7d99/inventory/history` (2026-12-22T14:21:14Z–14:21:15Z) | expected upload exit 1; history 200 total=14; latest counts scanned=120 managed=18 unmanaged=0 ignored=102 unreadable=1 manifest_ok=21, duplicate_groups=9/unreviewed=0, action_catalog_count=21, masked_findings_count=4, masked_scan_ok=false, runtime_uncovered_count=1, unreadable_count=1, inventory_ok=true/ok=false; no sensitive paths/findings/fingerprint/argv and no `[REDACTED]`; scripts 120, actions 21 inventory_report, incidents 5 dedup | `data/local-onboarding-task019.log`, `data/local-inventory-history-task019.json`, `data/local-machine-emit-task019.json` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . README.md SPEC.md docs/operations.md docs/plans/TASK-005-multi-user-multi-machine.md docs/plans/TASK-006-local-machine-onboarding.md docs/plans/TASK-007-script-audit-incidents.md docs/plans/TASK-008-local-script-dispositions.md docs/plans/TASK-009-machine-script-catalog.md docs/plans/TASK-010-masked-secret-scan.md docs/plans/TASK-011-incident-dashboard-disposition.md docs/plans/TASK-012-unreadable-duplicate-dispositions.md docs/plans/TASK-013-dashboard-browser-e2e.md docs/plans/TASK-014-machine-heartbeat.md docs/plans/TASK-015-machine-scoped-users.md docs/plans/TASK-016-railway-docker-lab-lanshi-dev.md docs/plans/TASK-017-dashboard-user-admin.md docs/plans/TASK-018-action-catalog-upload.md docs/plans/TASK-019-machine-inventory-history.md docs/plans/implementation/08-decisions/ADR-002-multi-user-multi-machine.md docs/plans/implementation/08-decisions/README.md docs/plans/implementation/03-contracts/incident-api.md docs/plans/implementation/03-contracts/action-wrapper.md docs/plans/implementation/README.md migrations/README.md` | passed after final edit (exit 0; see log) | `data/docs-check-task019.log` |
| Compose config / whitespace | `POSTGRES_PASSWORD=x AIOPS_API_TOKEN=y AIOPS_CALLBACK_SECRET=z docker compose -f deploy/docker-compose.yml config`; `git diff --check` | passed (exit 0; no deployment) | recorded in this task record |
| EPE check / verify | `/home/lanshi/.local/bin/epe check --root . --task TASK-019`; `/home/lanshi/.local/bin/epe verify --root . TASK-019` | check blocked only by draft design owner approval (log); verify passed with pytest-suite RUN evidence | `data/epe-check-task019.txt`, `data/epe-verify-task019.txt`, latest `engineering/evidence/RUN-*/evidence.json` |

## Risks / open questions

- 历史来源于平台审计事件，其保留策略/清理尚未定义；不存完整报告快照（避免路径/凭据元数据扩散），仅聚合摘要。
- 旧事件只有 ok/counts/generated_at；Dashboard 对缺失字段显示 `-`，不会伪造历史统计。
- 真实 Railway 部署与 lab/lanshi-dev 仍待所有者提供地址/密钥，未在本轮执行。
