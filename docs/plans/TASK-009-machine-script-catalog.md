---
schema_version: 1
id: TASK-009
type: Task
name: "Machine script inventory and action catalog APIs with dashboard detail"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-009 — 机器脚本/动作目录 API 与 Dashboard 详情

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
Evidence refs: latest `engineering/evidence/EVIDENCE-011.yaml`
Supersedes: none
Superseded by: none

## Objective

让平台统一视图真正覆盖本机纳管结果：新增只读 API 展示每台机器已上报的脚本
盘点明细/策略处置与 runtime findings（可按状态、策略类别、路径筛选和分页），
以及该机器 manifest 登记的 Action 元数据目录（不返回脚本内容/密钥）；Dashboard
机器中心增加点击详情视图展示脚本清单、runtime 未覆盖项和 Action 目录；用本机
真实数据验证 118 条脚本盘点与 21 个 Action 可读回，不修改主机。

## Acceptance conditions

- AC-1: `GET /api/v1/machines/{id}/scripts` 返回机器盘点报告明细：支持 `status`、`policy_category`、`q` 筛选、`limit/offset` 分页与 `total`，保留 counts/policy_categories/runtime 摘要与 manifest_scripts；未上传盘点返回明确 404；任何已认证角色可读。
- AC-2: `GET /api/v1/machines/{id}/actions` 按机器 manifest（DB 记录优先，其次 `AIOPS_MACHINE_REGISTRY`）返回该机器登记的 Action 元数据（名称、风险、人工审批/自动执行/只读/幂等、超时、schema、source/reference、category）；不返回脚本原文或密钥；manifest 缺失/非法返回明确 503 错误；任何已认证角色可读。
- AC-3: Dashboard 机器行可点击打开详情面板，展示机器摘要、runtime findings、脚本筛选表格和 Action 目录；全部 DOM 输出使用 textContent（无 innerHTML），静态资源测试与 Node 语法/门控测试保持通过。
- AC-4: 单元/API 测试覆盖筛选/分页/404/503/认证与元数据断言；本机真实 API 读回 118 条脚本、0 duplicate、0 unmanaged、100 ignored、21 Actions 与 1 条 runtime finding；文档/任务/证据/完整验证与提交同步，EPE 审批缺失如实记录。

## Scope

- Target entities: `MOD-INCIDENT`, `MOD-ORCHESTRATION`, `MOD-DASHBOARD`, `CONTRACT-INCIDENT-API`, `TASK-009`
- ChangeSet: `CHANGE-009`
- Write scope: `README.md`, `docs/operations.md`, `docs/plans/TASK-009-machine-script-catalog.md`, `docs/plans/implementation/03-contracts/incident-api.md`, `src/aiops/api.py`, `src/aiops/machines.py`, `src/aiops/errors.py`, `dashboard/index.html`, `dashboard/app.js`, `tests/test_multi_user_machine.py`, `tests/test_pack_and_dashboard.py`, `engineering/tasks/TASK-009.*`, `engineering/changesets/CHANGE-009.*`, `engineering/evidence/EVIDENCE-011.yaml`, `engineering/evidence/RUN-*/**`, `engineering/audit/events.jsonl`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`, `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`, `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline, `CONTRACT-INCIDENT-API` v1, `TASK-008` implemented, `AGENTS.md` current, `docs/plans/task-record.md` v2, `engineering/epe.yaml` schema-1

## Design notes (design → code)

- `MachineService.list_machine_scripts(...)` 读取最新 `MachineInventory.report` 中的
  `scripts`，过滤/分页后返回标准化字段（路径、状态、策略类别/原因、SHA-256、
  duplicate_count、managed_action 等），并附 counts/policy_categories、runtime
  未覆盖摘要与 `manifest_scripts`；报告缺失返回 `NOT_FOUND`。
- `MachineService.list_machine_actions(...)` 解析机器 manifest（DB
  `manifest_path` 或注册配置），使用现有 `build_default_registry`/manifest
  loader 的只读元数据，按 manifest 名称过滤并返回 `ActionDefinition.metadata()`
  的允许字段 + `machine_id`/`manifest`/`transport`；不执行任何 handler，不读取
  脚本内容；缺失/非法 manifest 抛出 `MACHINE_MANIFEST_UNAVAILABLE`（503）。
- Dashboard 新增机器详情面板（机器表格行点击），调用上述两个只读 API，使用现有
  `element`/`textContent` 渲染；筛选表单支持 status/policy_category/q，按钮关闭。
- API 测试使用临时 manifest（custom action）与已上传报告验证；本机真实验证使用
  本地 API 读取 `lanshi-ms-7d99` 结果并保存 JSON artifacts。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `MOD-INCIDENT` / script inventory API | `src/aiops/machines.py`, `src/aiops/api.py`, `src/aiops/errors.py` | `tests/test_multi_user_machine.py` |
| `MOD-ORCHESTRATION` / action catalog API | `src/aiops/machines.py` + manifest loader/registry metadata | `tests/test_multi_user_machine.py` |
| `MOD-DASHBOARD` | `dashboard/index.html`, `dashboard/app.js` | `tests/test_pack_and_dashboard.py` + local API |
| 文档 | `README.md`, `docs/operations.md`, contract delta | docs link check |

## Baseline / reproduction

Feature baseline at 2026-12-22T12:10:00Z UTC in
`/mnt/data/Projects/Systems/03_aiops` on HEAD `595156f` (clean worktree).
Machine APIs currently expose only inventory summary/full report and no scripts
filter view or action catalog; Dashboard machine table has no detail view.
Protected secret files were not read, printed, hashed into evidence, or committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| Full pytest suite | `.venv/bin/pytest -q -o addopts='' --disable-warnings` (cwd repo root; 2026-12-22T12:15:29Z–12:15:34Z) | passed (exit 0; 84 passed, 2 skipped) | `data/full-pytest-task009.log` |
| Focused tests | `.venv/bin/pytest -q -o addopts='' tests/test_multi_user_machine.py tests/test_pack_and_dashboard.py tests/test_machine_reporting.py --disable-warnings` (2026-12-22T12:15:34Z–12:15:37Z) | passed (exit 0; 21 passed) | `data/focused-task009.log` |
| Real machine scripts | `AIOPS_SCRIPT_MANIFEST=$PWD/data/scripts-manifest.yaml .venv/bin/pytest -q -o addopts='' tests/test_machine_scripts_real.py --disable-warnings` (2026-12-22T12:15:37Z–12:15:47Z) | passed (exit 0; 1 passed) | `data/machine-real-task009.log` |
| Local catalog APIs | local uvicorn on `data/aiops.db`; GET `/machines/lanshi-ms-7d99/scripts`, filters and `/actions` | passed (HTTP 200; scripts total 118 managed=18 duplicate=0 unmanaged=0 ignored=100 unreadable=1; runtime_ok=false/uncovered=1; manifest_scripts=21; actions total=21 incl `host.auto_clean.apply` high/requires_human; no absolute script path in action metadata) | `data/local-catalog-task009-state.json`, `data/local-machine-scripts-api.json`, `data/local-machine-actions-api.json` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . README.md SPEC.md docs/operations.md docs/plans/TASK-005-multi-user-multi-machine.md docs/plans/TASK-006-local-machine-onboarding.md docs/plans/TASK-007-script-audit-incidents.md docs/plans/TASK-008-local-script-dispositions.md docs/plans/TASK-009-machine-script-catalog.md docs/plans/implementation/08-decisions/ADR-002-multi-user-multi-machine.md docs/plans/implementation/08-decisions/README.md docs/plans/implementation/03-contracts/incident-api.md docs/plans/implementation/03-contracts/action-wrapper.md docs/plans/implementation/README.md migrations/README.md` | passed after final edit (exit 0; see log) | `data/docs-check-task009.log` |
| Compose config / whitespace | `POSTGRES_PASSWORD=x AIOPS_API_TOKEN=y AIOPS_CALLBACK_SECRET=z docker compose -f deploy/docker-compose.yml config`; `git diff --check` | passed (exit 0; no deployment) | recorded in this task record |
| EPE check / verify | `/home/lanshi/.local/bin/epe check --root . --task TASK-009`; `/home/lanshi/.local/bin/epe verify --root . TASK-009` | check blocked only by draft design owner approval (log); verify passed with pytest-suite RUN evidence | `data/epe-check-task009.txt`, `data/epe-verify-task009.txt`, latest `engineering/evidence/RUN-*/evidence.json` |

## Risks / open questions

- Action catalog 只返回 manifest 登记的脚本 Action 元数据，不返回任意 Shell 命令或脚本原文；执行仍必须经 Action Wrapper/审批。
- 远程机器 manifest 文件若在控制机不可读，动作目录接口会返回 503 `MACHINE_MANIFEST_UNAVAILABLE`；本机 manifest 可读。
- 本机脚本目录 118 条、Action 21 个、runtime finding 1 条与既有 5 个 Incident 保持一致；Dashboard 详情视图通过静态资源与 Node 语法/门控测试，未新增独立浏览器 E2E 脚本。
