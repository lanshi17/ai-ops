---
schema_version: 1
id: TASK-036
type: feature
name: "Enhance Dashboard user management module with editable profile, token expiry, and platform audit"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-036 — Dashboard 用户管理模块增强

Owner: dsh-pi
Protocol: v2
Type: feature
Tier: T2
Tooling: repo-native (client=DeepSeek Harness dsh-pi, date=2026-12-23)
Risk: medium
Design status: approved (repository owner explicit instruction in session, 2026-12-25; no EPE signature)
Implementation: implemented
Verification: passed (unit/static tests + local browser E2E + production browser smoke; EPE design gate expected blocked)
Evidence: unknown
Evidence refs: latest `engineering/evidence/EVIDENCE-037.yaml`
Supersedes: none
Superseded by: none

## Objective

在已有用户/Token 后端与管理员面板基础上完善前端用户管理模块：
显示名编辑保存、用户总数/启用/admin 汇总、带标签和可选过期时间的
Token 创建表单（取代 `window.prompt`）、展示最近使用时间与过期时间、
Token 列表/吊销交互，以及管理员平台管理审计（`/api/v1/audit/platform`）
查看；保持原有 RBAC、机器范围、一次性 Token 明文与安全边界不变，并部署
到 Railway 生产 `/dashboard/` 验证。

## Acceptance conditions

- AC-1: 用户管理面板显示用户总数/启用数/admin 数摘要；用户行显示
  username + user_id，并提供可编辑 `.user-display-name`、角色、机器范围、
  启用状态及保存按钮；保存请求包含 `display_name`，后端更新并返回新值。
- AC-2: 创建 Token 使用内联表单（标签 + 可选过期时间），不在 `window.prompt`
  收集；`datetime-local` 转换为 UTC ISO `expires_at`，提交后一次性明文面板
  仍显示，Token 列表展示创建/过期/最近使用/状态并可吊销；仅管理员可见，
  退出/非管理员时清空所有敏感行与 Token 文本。
- AC-3: 管理员面板展示 `GET /api/v1/audit/platform?limit=50` 最近平台管理
  审计（时间/操作者/角色/动作/资源/请求 ID）并支持刷新；用户/Token 操作后
  自动刷新；不把 Token 明文写入 DOM 列表/审计/日志。
- AC-4: 更新 `tests/test_pack_and_dashboard.py` 静态断言与
  `tests/test_dashboard_browser.py` 浏览器 E2E（含显示名更新、Token 过期
  创建、审计刷新检查）；`tests/test_multi_user_machine.py` 保持通过；全量
  pytest `127 passed, 2 skipped`（含 Playwright），`node --check` 通过。
- AC-5: 更新 README/docs/operations 说明；部署 `railway up --service
  aiops-api` 成功并验证生产 Dashboard 用户管理模块（3 用户、3 显示名输入、
  Token 创建表单、22 条平台审计、无 console/page error、DOM 无 Token）。
- AC-6: 任务/变更/证据记录、文档链接检查、EPE verify/check 并提交；不修改
  生产用户 Token/权限/Incidents，不执行任何主机脚本。

## Scope

- Target entities: `MOD-DASHBOARD`, `MOD-CORE`, `TASK-036`
- ChangeSet: `CHANGE-036`
- Write scope: `dashboard/index.html`, `dashboard/app.js`, `tests/test_pack_and_dashboard.py`, `tests/test_dashboard_browser.py`, `README.md`, `docs/operations.md`, `docs/plans/TASK-036-user-management-module.md`, `engineering/tasks/TASK-036.*`, `engineering/changesets/CHANGE-036.*`, `engineering/evidence/EVIDENCE-037.yaml`, `engineering/evidence/RUN-*/**`, `engineering/audit/events.jsonl`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`, `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`, `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`, `data/railway-parent.env`, `data/railway-owner.env`, `data/aiops-agent-worker.env`, `data/railway-notification-hub-vars.json`, `data/agent.env`, `data/docker-config/**`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline, `TASK-005` implemented, `TASK-017` implemented, `TASK-034` implemented, `TASK-035` implemented, `AGENTS.md` current, `docs/plans/task-record.md` v2, `engineering/epe.yaml` schema-1

## Design notes (design → code)

- 复用现有后端接口（`PATCH /api/v1/users/{id}` 已支持 `display_name`，
  `POST /users/{id}/tokens` 已支持 `expires_at`，`GET /audit/platform` 已支持
  管理员查询），只增强 Dashboard 静态前端与测试，不改数据库/迁移。
- 用户行保留原有 `.user-role/.user-scope/.user-active/.user-save/
  .user-token-create/.user-token-manage` 选择器，新增 `.user-display-name`；
  创建 Token 面板新增 `#user-token-create-panel/#user-token-create-form/
  #token-label/#token-expires/#token-create-cancel`，不再使用原生
  `window.prompt`；一次性 Token 明文仍只在 `#user-token-value` 中显示并由
  “我已保存并清除”清空，不写 localStorage，不在 JS 中使用 innerHTML。
- 平台审计表格只显示 `created_at/actor/actor_role/action/resource_type/
  resource_id/request_id`，不渲染 actor token/details 敏感内容；错误消息只
  显示 API 返回的脱敏 message。
- 部署使用 `railway up --service aiops-api` 发布当前代码，并验证生产
  Dashboard；注意该服务仍连接 GitHub 自动部署，后续 push 可能覆盖。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `MOD-DASHBOARD` / 用户管理 UI | `dashboard/index.html`, `dashboard/app.js` | static tests + local browser E2E + production smoke |
| 用户/Token/审计 API 使用 | existing `/api/v1/users`, tokens, `/audit/platform` | `tests/test_multi_user_machine.py`, browser checks |
| 文档/部署 | README, docs/operations, Railway deploy | docs link check + deployment summary |

## Baseline / reproduction

Feature baseline at 2026-12-23T03:37:00Z UTC in
`/mnt/data/Projects/Systems/03_aiops` on HEAD `278c8db` (clean worktree).
The admin panel could create users, edit role/scope/active and create tokens
only through `window.prompt` without expiry; display_name was not editable,
last-used was not shown, and platform administration audit was not rendered.
Backend user/token/platform-audit APIs already existed. Protected secrets were
not printed/committed or included in evidence.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| JS syntax + static/API tests | `node --check dashboard/app.js`; `.venv/bin/pytest -q -o addopts='' tests/test_pack_and_dashboard.py tests/test_multi_user_machine.py --disable-warnings` | exit 0; 12 passed; new IDs/selectors asserted | `data/focused-task036.log` (static/API run output) |
| Browser E2E | `PLAYWRIGHT_BROWSERS_PATH=/home/lanshi/.cache/ms-playwright .venv/bin/pytest -q -o addopts='' tests/test_dashboard_browser.py --disable-warnings` | exit 0; 1 passed; display-name update, token expiry form, platform audit and revoke verified | `data/dashboard-browser-user-task036.log` |
| Full pytest (incl. browser) | `PLAYWRIGHT_BROWSERS_PATH=/home/lanshi/.cache/ms-playwright .venv/bin/pytest -q -o addopts='' --disable-warnings` (2026-12-23T03:41:28Z–03:41:40Z) | passed (127 passed, 2 skipped) | `data/full-pytest-task036.log` |
| Railway deploy | `railway up --service aiops-api --detach --json`; poll deployment | deployment `46a25de8-1125-45ee-a53f-d32eb42fa16e` SUCCESS | `data/railway-deploy-task036-summary.json` |
| Production Dashboard smoke | Playwright opens Railway `/dashboard/`, owner token, refresh | 3 users summary `共 3 个用户 · 启用 3 · admin 1`; 3 `.user-display-name`; token create form present; 22 platform audit rows; no page/console errors; token not in DOM | `data/railway-dashboard-user-module-smoke.json` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . ...` | passed after final edit (exit 0; see log) | `data/docs-check-task036.log` |
| EPE check / verify | `/home/lanshi/.local/bin/epe check --root . --task TASK-036`; `/home/lanshi/.local/bin/epe verify --root . TASK-036` | verify passed; check blocked only by draft design owner approval (log) | `data/epe-check-task036.txt`, `data/epe-verify-task036.txt`, latest `engineering/evidence/RUN-*/evidence.json` |

## Risks / open questions

- 用户管理仍基于 API Token（无密码/OIDC 登录）；owner 需从本地
  `data/railway-owner.env` 读取 Token 输入 Dashboard。
- Token 明文仅一次性显示；如管理员丢失明文需吊销后重新创建，无法从服务端
  恢复；平台审计只展示最近 50 条，完整历史通过 API 分页查询。
- Railway `aiops-api` 仍可能被 GitHub `lanshi17/ai-ops` 旧提交自动部署覆盖；
  若再次发生需重新 `railway up` 或由 owner 断开自动部署。
