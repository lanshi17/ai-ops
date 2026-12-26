---
schema_version: 1
id: TASK-018
type: Task
name: "Uploaded sanitized action catalog and new local script dispositions"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-018 — 中央 Action 目录上报与本机新发现脚本处置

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
Evidence refs: latest `engineering/evidence/EVIDENCE-020.yaml`
Supersedes: none
Superseded by: none

## Objective

让 Railway 中央控制面在没有本机 manifest 文件的情况下也能展示机器登记的
Action 目录：`aiops-machine-report` 将脱敏的 Action 元数据作为 `action_catalog`
随盘点上报；API 严格校验并保存，`/actions` 优先读取已上传目录（回退本机
manifest）。同时对本机新出现的未纳管脚本
`/home/lanshi/aTrust-of-CSU/atrust-chrome-cookie-keys.py` 与
`atrust-chrome-cookies.mjs` 完成只读评审与显式 policy 处置（`out_of_scope`），
保持本机 `unmanaged=0`、无新增 Incident、无主机文件修改。

## Acceptance conditions

- AC-1: `build_machine_report` 在存在 manifest 时生成 `action_catalog`（仅脱敏元数据，含 machine_id/manifest_reference，不含 argv、脚本内容、绝对脚本路径或密钥）与 `action_catalog_error`（null 或异常类型）；无 manifest 时为 `[]`/null；构建 registry 失败不破坏盘点报告主体。
- AC-2: inventory API 白名单校验 `action_catalog` 字段/类型/machine_id 与 `action_catalog_error`，拒绝未知字段（含 `value`）与不匹配 machine_id；摘要包含 `action_catalog_count`；`/actions` 优先返回已上传目录（`catalog_source=inventory_report`），旧报告/无目录回退本地 manifest（`local_manifest`），两者都无/失效才 503。
- AC-3: 浏览器 E2E 的机器不设置 `manifest_path`，通过上传的 `action_catalog` 展示 Action 表格（test.echo/低风险/无需人工），证明 Railway 风格中央展示路径；无 console error。
- AC-4: 本机新脚本评审处置：两个 aTrust 浏览器/keyring cookie helper 在未入库 policy 中登记 `out_of_scope`（不进入 Action Wrapper、不执行）；本机盘点结果 `scanned=120/managed=18/duplicate=0/unmanaged=0/ignored=102/unreadable=1/manifest_ok=21`、`duplicate_groups=9/unreviewed_duplicate_groups=0`、4 条既有脱敏凭据发现不变；上传/emit 两轮/本轮保持 5 个 script-audit Incident 去重；`/actions` 返回 21 个 Actions 且无绝对脚本路径。
- AC-5: 文档/契约/任务/证据/完整 pytest/文档检查/Compose/EPE verify 并提交；不读取/提交受保护文件或主机脚本原文。

## Scope

- Target entities: `MOD-ORCHESTRATION`, `MOD-INCIDENT`, `MOD-DASHBOARD`, `TASK-018`
- ChangeSet: `CHANGE-018`
- Write scope: `README.md`, `docs/operations.md`, `docs/plans/TASK-018-action-catalog-upload.md`, `docs/plans/implementation/03-contracts/incident-api.md`, `src/aiops/machine_report.py`, `src/aiops/machines.py`, `tests/test_action_catalog.py`, `tests/test_dashboard_browser.py`, `engineering/tasks/TASK-018.*`, `engineering/changesets/CHANGE-018.*`, `engineering/evidence/EVIDENCE-020.yaml`, `engineering/evidence/RUN-*/**`, `engineering/audit/events.jsonl`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`, `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`, `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline, `CONTRACT-INCIDENT-API` v1, `ADR-002` draft, `TASK-017` implemented, `AGENTS.md` current, `docs/plans/task-record.md` v2, `engineering/epe.yaml` schema-1

## Design notes (design → code)

- `machine_report.build_machine_report` 复用 `load_script_manifest` +
  `build_default_registry` 生成 Action metadata，追加 `machine_id` 与
  `manifest_reference`；异常只记录类型到 `action_catalog_error`，不泄露路径/
  内容/密钥。metadata 不包含 argv/script_path；`source_script` 为相对 reference。
- `machines._validate_inventory_payload` 严格白名单校验 `action_catalog` 字段
  与类型，拒绝额外字段及 machine_id 不匹配；摘要增加 `action_catalog_count`；
  `list_machine_actions` 优先读取最新 inventory 的 `action_catalog`，无目录时
  保持旧的 manifest 解析路径并补充 `catalog_source` 标识。
- 本机新增两个 aTrust 桌面登录 cookie helper 经只读检查为读取用户 keyring/
  Chrome profile 的辅助脚本；不纳入 Action、不执行、不改主机，加入未入库
  policy `out_of_scope` 并重新盘点上传，验证无新增 Incident/凭据发现。
- 浏览器 E2E 种子机器不提供 `manifest_path`，报告内嵌 catalog，Dashboard
  依赖 `/actions` 上传目录渲染 Action 表格，覆盖 Railway 中央场景。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `MOD-ORCHESTRATION` / report catalog | `src/aiops/machine_report.py` | `tests/test_action_catalog.py` |
| `MOD-INCIDENT` / upload validation + actions | `src/aiops/machines.py` | `tests/test_action_catalog.py`, `tests/test_multi_user_machine.py` |
| `MOD-DASHBOARD` / central actions | existing machine detail using `/actions` | `tests/test_dashboard_browser.py` |
| 本机 dispositions | untracked policy + local onboarding artifacts | `data/local-onboarding-task018.log`, `data/local-action-catalog-task018.json` |

## Baseline / reproduction

Feature baseline at 2026-12-22T14:08:00Z UTC in
`/mnt/data/Projects/Systems/03_aiops` on HEAD `896717b` (clean worktree).
`/actions` requires a manifest readable on the API host (503 on Railway central
host), and latest local inventory discovered 2 new unmanaged aTrust helper
scripts (`120 scanned, 2 unmanaged`). Protected secret files were not read,
printed, hashed into evidence, or committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| Full pytest suite | `.venv/bin/pytest -q -o addopts='' --disable-warnings` (cwd repo root; 2026-12-22T14:14:41Z–14:14:47Z) | passed (exit 0; 100 passed, 3 skipped) | `data/full-pytest-task018.log` |
| Focused catalog/report/API/dashboard tests | `.venv/bin/pytest -q -o addopts='' tests/test_action_catalog.py tests/test_machine_reporting.py tests/test_multi_user_machine.py tests/test_pack_and_dashboard.py --disable-warnings` (2026-12-22T14:14:47Z–14:14:50Z) | passed (exit 0; 24 passed) | `data/focused-task018.log` |
| Browser E2E with uploaded catalog | `PLAYWRIGHT_BROWSERS_PATH=... .venv/bin/pytest -q -o addopts='' tests/test_dashboard_browser.py --disable-warnings -s` (2026-12-22T14:10:56Z–14:11:00Z) | passed (exit 0; 1 passed; machine without manifest_path serves Action table from inventory action_catalog) | `data/browser-task018.log` |
| Real machine scripts | `AIOPS_SCRIPT_MANIFEST=$PWD/data/scripts-manifest.yaml .venv/bin/pytest -q -o addopts='' tests/test_machine_scripts_real.py --disable-warnings` (2026-12-22T14:14:50Z–14:15:01Z) | passed (exit 0; 1 passed) | `data/machine-real-task018.log` |
| Local report/action catalog/new dispositions | local uvicorn on `data/aiops.db`; `aiops.machine_report --secret-scan --upload --emit-incidents` with updated untracked policy (2026-12-22T14:12:56Z–14:12:57Z) | expected upload exit 1 (runtime gap); uploaded; counts scanned=120 managed=18 duplicate=0 unmanaged=0 ignored=102 unreadable=1 manifest_ok=21; duplicate_groups=9/unreviewed=0; 2 new aTrust helpers ignored `out_of_scope`; action_catalog=21; `/actions` total=21 catalog_source=inventory_report, no absolute script paths; 5 script-audit Incidents created=0/dedup=5; secret findings 4 | `data/local-onboarding-task018.log`, `data/local-action-catalog-task018.json`, `data/local-machine-report.json`, `data/local-machine-emit-task018.json` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . README.md SPEC.md docs/operations.md docs/plans/TASK-005-multi-user-multi-machine.md docs/plans/TASK-006-local-machine-onboarding.md docs/plans/TASK-007-script-audit-incidents.md docs/plans/TASK-008-local-script-dispositions.md docs/plans/TASK-009-machine-script-catalog.md docs/plans/TASK-010-masked-secret-scan.md docs/plans/TASK-011-incident-dashboard-disposition.md docs/plans/TASK-012-unreadable-duplicate-dispositions.md docs/plans/TASK-013-dashboard-browser-e2e.md docs/plans/TASK-014-machine-heartbeat.md docs/plans/TASK-015-machine-scoped-users.md docs/plans/TASK-016-railway-docker-lab-lanshi-dev.md docs/plans/TASK-017-dashboard-user-admin.md docs/plans/TASK-018-action-catalog-upload.md docs/plans/implementation/08-decisions/ADR-002-multi-user-multi-machine.md docs/plans/implementation/08-decisions/README.md docs/plans/implementation/03-contracts/incident-api.md docs/plans/implementation/03-contracts/action-wrapper.md docs/plans/implementation/README.md migrations/README.md` | passed after final edit (exit 0; see log) | `data/docs-check-task018.log` |
| Compose config / whitespace | `POSTGRES_PASSWORD=x AIOPS_API_TOKEN=y AIOPS_CALLBACK_SECRET=z docker compose -f deploy/docker-compose.yml config`; `git diff --check` | passed (exit 0; no deployment) | recorded in this task record |
| EPE check / verify | `/home/lanshi/.local/bin/epe check --root . --task TASK-018`; `/home/lanshi/.local/bin/epe verify --root . TASK-018` | check blocked only by draft design owner approval (log); verify passed with pytest-suite RUN evidence | `data/epe-check-task018.txt`, `data/epe-verify-task018.txt`, latest `engineering/evidence/RUN-*/evidence.json` |

## Risks / open questions

- 上传的 `action_catalog` 是机器上报的脱敏元数据，不是执行凭证；真正执行仍由受控 Runner/Wrapper 使用本机 manifest 与审批，Railway 控制面不执行本机脚本。
- 两个 aTrust 辅助脚本被处置为 `out_of_scope`；若所有者后续希望自动化 CSU 登录，应另行设计最小权限凭据流程并审批，当前不将其纳入 Action。
- `action_catalog` 由机器上报者提供，需依赖既有报告上传权限与 machine_scope 隔离；API 已限制字段且禁止脚本内容/argv/额外值。
