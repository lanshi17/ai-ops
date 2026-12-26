---
schema_version: 1
id: TASK-017
type: Task
name: "Dashboard admin user, machine-scope and token management"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-017 — Dashboard 用户/机器范围/Token 管理面板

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
Evidence refs: latest `engineering/evidence/EVIDENCE-019.yaml`
Supersedes: none
Superseded by: none

## Objective

为 TASK-015 的 `machine_scope` 与多用户/多机器协作提供 Dashboard 管理员界面：
admin 可在浏览器中查看/创建/更新用户（角色、启停、机器范围）、为用户创建
Token（明文仅显示一次并清除）、查看 Token 列表并吊销 Token；普通
operator/viewer 不显示该面板。敏感 Token 值只用 `textContent` 写入 DOM 的
一次性面板，不写入 localStorage/审计/截图；后端权限与审计仍由既有 API 强制。

## Acceptance conditions

- AC-1: `#user-admin-panel` 仅 admin（含服务管理员）显示，非 admin 隐藏并清空用户/Token DOM；用户表支持创建用户、行内修改 role/active/machine_scope 并调用既有 PATCH；错误显示在 `#user-admin-message`。
- AC-2: 行内“创建 Token”输入标签后调用 `POST /users/{id}/tokens`，在 `#user-token-value` 仅以 `textContent` 显示明文一次；`#dismiss-token` 清除明文/警告并隐藏；Token 列表 `#user-token-rows` 展示标签/前缀/状态，吊销需确认并调用 DELETE，吊销后 Token 认证返回 401。
- AC-3: Dashboard 静态/Node 测试覆盖新 DOM id、JS 契约且 `content` 仍禁止 `innerHTML`；真实 Chromium E2E 覆盖 admin 创建 `machine_scope` 用户、更新角色/范围、创建/验证/吊销 Token、`whoami`/机器范围 403/Incident 过滤断言、operator 隐藏面板、无 console error、截图不含明文 Token。
- AC-4: README/操作文档/任务记录/证据/EPE verify/完整 pytest/文档检查/Compose/whitespace 检查并提交；不修改主机脚本或受保护文件。

## Scope

- Target entities: `MOD-DASHBOARD`, `MOD-CORE`, `TASK-017`
- ChangeSet: `CHANGE-017`
- Write scope: `README.md`, `docs/operations.md`, `docs/plans/TASK-017-dashboard-user-admin.md`, `dashboard/index.html`, `dashboard/app.js`, `tests/test_pack_and_dashboard.py`, `tests/test_dashboard_browser.py`, `engineering/tasks/TASK-017.*`, `engineering/changesets/CHANGE-017.*`, `engineering/evidence/EVIDENCE-019.yaml`, `engineering/evidence/RUN-*/**`, `engineering/audit/events.jsonl`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`, `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`, `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline, `CONTRACT-INCIDENT-API` v1, `TASK-015` implemented, `TASK-016` implemented, `AGENTS.md` current, `docs/plans/task-record.md` v2, `engineering/epe.yaml` schema-1

## Design notes (design → code)

- 复用全部既有 User/Token API 与审计/权限校验，不新增后端端点/迁移；前端
  以 DOM `element()`/`textContent` 构建表格，避免 innerHTML 与 Token XSS。
- `loadWhoami` 发现 `role === "admin"` 时显示面板并加载 `/users`；否则
  `hideUserAdmin()` 隐藏面板、清空 Token 明文/列表与用户行。
- 用户行：role select、active checkbox、scope text（逗号分隔，留空=全部）、
  保存按钮 PATCH `{role,active,machine_scope}`；创建 Token 用 `window.prompt`
  取标签，响应明文写入 `#user-token-value`，不进入 console/消息/存储；
  `#dismiss-token` 立即清空。Token 列表通过 DELETE 吊销（`window.confirm`）。
- 浏览器 E2E 复用临时 API/临时 DB + Playwright；服务 Token 预置 admin 用户，
  用 admin 用户 Token 登录后创建/更新/发 Token/吊销 `ui-scoped` 操作者，并用
  真实 API 验证 `whoami`、`machine_scope` 列表裁剪、范围外 403、Incident 过滤
  和吊销后 401；operator 页面断言面板隐藏。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `MOD-DASHBOARD` / DOM/JS | `dashboard/index.html`, `dashboard/app.js` | `tests/test_pack_and_dashboard.py`, `tests/test_dashboard_browser.py` |
| `MOD-CORE` / scope/token API | existing TASK-015 APIs | browser API assertions + `tests/test_machine_scope.py` |

## Baseline / reproduction

Feature baseline at 2026-12-22T13:58:00Z UTC in
`/mnt/data/Projects/Systems/03_aiops` on HEAD `99d0259` (clean worktree).
User/token/machine-scope APIs exist, but admins must use curl/API docs to manage
users and Tokens; the Dashboard has no user management panel. Protected secret
files were not read, printed, hashed into evidence, or committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| Full pytest suite (portable default) | `.venv/bin/pytest -q -o addopts='' --disable-warnings` (cwd repo root; 2026-12-22T14:01:06Z–14:01:13Z) | passed (exit 0; 98 passed, 3 skipped; browser skipped without Chromium cache env) | `data/full-pytest-task017.log` |
| Focused static/scope tests | `.venv/bin/pytest -q -o addopts='' tests/test_pack_and_dashboard.py tests/test_machine_scope.py --disable-warnings` (2026-12-22T14:01:13Z–14:01:14Z) | passed (exit 0; 8 passed; Node syntax/static DOM contract included) | `data/focused-task017.log` |
| Browser E2E with admin UI | `PLAYWRIGHT_BROWSERS_PATH=... .venv/bin/pytest -q -o addopts='' tests/test_dashboard_browser.py --disable-warnings -s` (2026-12-22T13:59:24Z–13:59:28Z) | passed (exit 0; 1 passed; operator hidden panel + admin create/update user, scope token API checks, one-time token display/dismiss, token list/revoke 401, no console errors, screenshot after token cleared) | `data/browser-task017.log`, `data/dashboard-browser-users-task017.png` |
| Real machine scripts | `AIOPS_SCRIPT_MANIFEST=$PWD/data/scripts-manifest.yaml .venv/bin/pytest -q -o addopts='' tests/test_machine_scripts_real.py --disable-warnings` (2026-12-22T14:01:14Z–14:01:21Z) | passed (exit 0; 1 passed) | `data/machine-real-task017.log` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . README.md SPEC.md docs/operations.md docs/plans/TASK-005-multi-user-multi-machine.md docs/plans/TASK-006-local-machine-onboarding.md docs/plans/TASK-007-script-audit-incidents.md docs/plans/TASK-008-local-script-dispositions.md docs/plans/TASK-009-machine-script-catalog.md docs/plans/TASK-010-masked-secret-scan.md docs/plans/TASK-011-incident-dashboard-disposition.md docs/plans/TASK-012-unreadable-duplicate-dispositions.md docs/plans/TASK-013-dashboard-browser-e2e.md docs/plans/TASK-014-machine-heartbeat.md docs/plans/TASK-015-machine-scoped-users.md docs/plans/TASK-016-railway-docker-lab-lanshi-dev.md docs/plans/TASK-017-dashboard-user-admin.md docs/plans/implementation/08-decisions/ADR-002-multi-user-multi-machine.md docs/plans/implementation/08-decisions/README.md docs/plans/implementation/03-contracts/incident-api.md docs/plans/implementation/03-contracts/action-wrapper.md docs/plans/implementation/README.md migrations/README.md` | passed after final edit (exit 0; see log) | `data/docs-check-task017.log` |
| Compose config / whitespace | `POSTGRES_PASSWORD=x AIOPS_API_TOKEN=y AIOPS_CALLBACK_SECRET=z docker compose -f deploy/docker-compose.yml config`; `git diff --check` | passed (exit 0; no deployment) | recorded in this task record |
| EPE check / verify | `/home/lanshi/.local/bin/epe check --root . --task TASK-017`; `/home/lanshi/.local/bin/epe verify --root . TASK-017` | check blocked only by draft design owner approval (log); verify passed with pytest-suite RUN evidence | `data/epe-check-task017.txt`, `data/epe-verify-task017.txt`, latest `engineering/evidence/RUN-*/evidence.json` |

## Risks / open questions

- 明文 Token 必须由管理员立即保存到密钥管理器；页面只显示一次并支持清除，不在 localStorage 或服务端日志保存明文。
- Dashboard 管理面板不替代后端 RBAC/机器范围校验；直接 API 调用仍受 TASK-015 强制约束。
- 真实 Railway 部署/域名/机器仍未配置；本轮不涉及真实用户/Token 的创建或轮换。
