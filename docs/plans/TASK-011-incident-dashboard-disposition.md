---
schema_version: 1
id: TASK-011
type: Task
name: "Incident dashboard audit details and manual acknowledge/close controls"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-011 — Incident Dashboard 审计详情与人工确认/关闭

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
Evidence refs: latest `engineering/evidence/EVIDENCE-013.yaml`
Supersedes: none
Superseded by: none

## Objective

完善 Dashboard 的故障处置闭环：Incident 详情显示 `alert` 审计载荷与机器跳转；
为未关闭/未抑制 Incident 提供“确认告警”和“人工关闭（必填说明）”按钮，复用既有
Incident API `/ack` 与 `/resolve`（manual_close=true）并正确绑定操作者、幂等 request_id
与用户 Token 身份；让 5 个本机 script-audit Incident 的路径/unit/原因/建议可人工查看
并在获批后处置，不在本地真实验证中自行关闭 Incident。

## Acceptance conditions

- AC-1: Incident 详情用 `textContent` 展示 `alert` JSON 审计载荷；当 Incident 有 `machine_id` 时提供“查看机器详情”按钮并打开对应机器详情面板；保留既有 AI/执行/时间线/审批显示。
- AC-2: 状态为 `CLOSED`/`SUPPRESSED` 时不显示确认/人工关闭按钮；其他状态显示按钮。确认调用 `POST /api/v1/incidents/{id}/ack`（唯一 request_id、operator/note），人工关闭调用 `/resolve`（`manual_close=true`、必填 note、resolution 文本、唯一 request_id）；用户 Token 自动使用认证用户名，旧服务 Token 提示输入 operator；失败显示错误，成功刷新列表与详情。
- AC-3: 新增 Node 门控测试验证 `incidentMutable`（RECEIVED/AWAITING_HUMAN=true；CLOSED/SUPPRESSED=false）与既有 approval gate；静态测试检查 alert/actions 元素、endpoints 与无 innerHTML。
- AC-4: 文档/任务/证据/完整 pytest/文档检查/Compose/EPE verify 同步；不修改本机真实 Incident 状态或主机脚本；EPE 审批缺失如实记录。

## Scope

- Target entities: `MOD-DASHBOARD`, `MOD-INCIDENT`, `TASK-011`
- ChangeSet: `CHANGE-011`
- Write scope: `README.md`, `docs/operations.md`, `docs/plans/TASK-011-incident-dashboard-disposition.md`, `dashboard/index.html`, `dashboard/app.js`, `tests/test_pack_and_dashboard.py`, `engineering/tasks/TASK-011.*`, `engineering/changesets/CHANGE-011.*`, `engineering/evidence/EVIDENCE-013.yaml`, `engineering/evidence/RUN-*/**`, `engineering/audit/events.jsonl`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`, `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`, `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline, `TASK-009` implemented, `AGENTS.md` current, `docs/plans/task-record.md` v2, `engineering/epe.yaml` schema-1

## Design notes (design → code)

- Dashboard Incident 详情新增 `#incident-actions` 按钮容器、`#alert-payload` 只读
  pre 区块；`renderDetail` 调用 `renderIncidentActions` 与 payload 渲染。
- 复用 `state.principal`：用户 Token 操作者固定为 `username`，服务 Token 用 prompt；
  `submitAck`/`submitManualClose` 生成 `dash-ack-*`/`dash-close-*` 唯一 request_id，
  人工关闭要求非空 note，调用既有 API 后刷新 Incident 列表和当前详情。
- 纯函数 `incidentMutable` 暴露到 `window.AIOPS_DASHBOARD` 供 Node 单元门控测试；
  所有 DOM 仍只用 `textContent`/`element`，不使用 innerHTML。
- 真实验证只跑测试与静态服务检查，不对 `data/aiops.db` 中现有 5 个
  script-audit Incident 执行确认/关闭；处置由仓库所有者通过 Dashboard/API 决定。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `MOD-DASHBOARD` | `dashboard/index.html`, `dashboard/app.js` | `tests/test_pack_and_dashboard.py` |
| `MOD-INCIDENT` UI calls | existing `/ack` and `/resolve` endpoints | Node/static tests + existing API tests |
| 文档 | `README.md`, `docs/operations.md` | docs link check |

## Baseline / reproduction

Feature baseline at 2026-12-22T12:33:00Z UTC in
`/mnt/data/Projects/Systems/03_aiops` on HEAD `00c35fd` (clean worktree).
Dashboard Incident detail shows summary/timeline/approvals/AI/resolution but
not `alert` payload or machine jump, and has no acknowledge/manual-close
controls; local 5 script-audit Incidents remain RECEIVED awaiting owner
disposition. Protected secret files were not read, printed, hashed into
evidence, or committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| Full pytest suite | `.venv/bin/pytest -q -o addopts='' --disable-warnings` (cwd repo root; 2026-12-22T12:34:11Z–12:34:16Z) | passed (exit 0; 87 passed, 2 skipped) | `data/full-pytest-task011.log` |
| Focused dashboard tests + Node syntax | `.venv/bin/pytest -q -o addopts='' tests/test_pack_and_dashboard.py --disable-warnings`; `node --check dashboard/app.js` (2026-12-22T12:34:16Z–12:34:17Z) | passed (exit 0; 6 passed; Node gate checks approvalActionable + incidentMutable) | `data/focused-task011.log` |
| Real machine scripts | `AIOPS_SCRIPT_MANIFEST=$PWD/data/scripts-manifest.yaml .venv/bin/pytest -q -o addopts='' tests/test_machine_scripts_real.py --disable-warnings` (2026-12-22T12:34:17Z–12:34:22Z) | passed (exit 0; 1 passed) | `data/machine-real-task011.log` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . README.md SPEC.md docs/operations.md docs/plans/TASK-005-multi-user-multi-machine.md docs/plans/TASK-006-local-machine-onboarding.md docs/plans/TASK-007-script-audit-incidents.md docs/plans/TASK-008-local-script-dispositions.md docs/plans/TASK-009-machine-script-catalog.md docs/plans/TASK-010-masked-secret-scan.md docs/plans/TASK-011-incident-dashboard-disposition.md docs/plans/implementation/08-decisions/ADR-002-multi-user-multi-machine.md docs/plans/implementation/08-decisions/README.md docs/plans/implementation/03-contracts/incident-api.md docs/plans/implementation/03-contracts/action-wrapper.md docs/plans/implementation/README.md migrations/README.md` | passed after final edit (exit 0; see log) | `data/docs-check-task011.log` |
| Compose config / whitespace | `POSTGRES_PASSWORD=x AIOPS_API_TOKEN=y AIOPS_CALLBACK_SECRET=z docker compose -f deploy/docker-compose.yml config`; `git diff --check` | passed (exit 0; no deployment) | recorded in this task record |
| EPE check / verify | `/home/lanshi/.local/bin/epe check --root . --task TASK-011`; `/home/lanshi/.local/bin/epe verify --root . TASK-011` | check blocked only by draft design owner approval (log); verify passed with pytest-suite RUN evidence | `data/epe-check-task011.txt`, `data/epe-verify-task011.txt`, latest `engineering/evidence/RUN-*/evidence.json` |

## Risks / open questions

- Dashboard 人工关闭沿用既有 Incident API 语义（manual_close=true + 必填 note）；不会自动修复主机或脚本问题。
- 本机真实 Incident 状态验证不执行，避免代行仓库所有者的处置决定；仅用临时 API/JS 测试覆盖交互与门控。
