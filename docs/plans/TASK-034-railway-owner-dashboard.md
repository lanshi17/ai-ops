---
schema_version: 1
id: TASK-034
type: feature
name: "Bootstrap Railway owner admin account and verify Dashboard access"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-034 — Railway 所有者管理员账号与 Dashboard 访问验证

Owner: dsh-pi
Protocol: v2
Type: feature
Tier: T2
Tooling: repo-native (client=DeepSeek Harness dsh-pi, date=2026-12-23)
Risk: medium
Design status: approved (repository owner explicit instruction in session, 2026-12-25; no EPE signature)
Implementation: implemented
Verification: passed (Railway API + production Dashboard browser checks; EPE design gate expected blocked)
Evidence: unknown
Evidence refs: latest `engineering/evidence/EVIDENCE-035.yaml`
Supersedes: none
Superseded by: none

## Objective

为 Railway 母容器创建仓库所有者的管理员账号 `lanshi`（active、role=admin、
全局 machine_scope）并签发 Dashboard 用户 Token；Token 只保存在本机未入库
`data/railway-owner.env`（600），不打印/不入库/不入证据。使用该 Token 验证
管理员 API 与生产 `/dashboard/` 浏览器界面，并补充所有者账号 bootstrap
操作文档。

## Acceptance conditions

- AC-1: Railway 创建用户 `lanshi`（display_name `lanshi（owner）`、role
  `admin`、`machine_scope=[]`、active true），创建 Token `dashboard-owner`
  （token id `tok-17d214a7fa254fa0`）；Token 明文仅写入本机未入库
  `data/railway-owner.env`（600），未打印、未提交、未进入证据；服务 Token
  保持仅在 `data/railway-parent.env`。
- AC-2: 使用 owner Token 调用 `/api/v1/auth/whoami` 返回 200，`username=lanshi`、
  `role=admin`、`auth_method=user_token`、`machine_scope=[]`；`/api/v1/users`
  返回 200（3 个用户：lanshi-dev-agent、lab-agent、lanshi）；`/api/v1/machines`
  返回 200（`lab`、`lanshi-dev` 均 online）；`/api/v1/incidents` 仍为 13 个
  `RECEIVED`，未修改任何 Incident。
- AC-3: 本地 Playwright 实际打开生产 Dashboard `https://aiops-api-production.up.railway.app/dashboard/`，
  填入 owner Token 并刷新：当前用户显示 `lanshi（owner） · admin`，管理员
  面板可见，页面出现 `lanshi-dev`、`lab`、`lanshi`，无 pageerror/console error，
  Token 不出现在 DOM 中。
- AC-4: 更新 `docs/operations.md` 的所有者账号 bootstrap 步骤；文档链接检查、
  EPE verify/check 并提交；不改变主机脚本/容器/已有 Incidents。

## Scope

- Target entities: `MOD-ORCHESTRATION`, `TASK-025`, `TASK-034`
- ChangeSet: `CHANGE-034`
- Write scope: `docs/operations.md`, `docs/plans/TASK-034-railway-owner-dashboard.md`, `engineering/tasks/TASK-034.*`, `engineering/changesets/CHANGE-034.*`, `engineering/evidence/EVIDENCE-035.yaml`, `engineering/evidence/RUN-*/**`, `engineering/audit/events.jsonl`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`, `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`, `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`, `data/railway-parent.env`, `data/railway-owner.env`, `data/agent.env`, `data/docker-config/**`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline, `TASK-025` plan implemented, `TASK-031` implemented, `TASK-033` implemented, `AGENTS.md` current, `docs/plans/task-record.md` v2, `engineering/epe.yaml` schema-1

## Design notes (design → code)

- 使用本地未入库 `data/railway-parent.env` 的服务 Token 调用 Railway
  `/api/v1/users` 和 `/users/{id}/tokens`；owner Token 输出到本地未入库
  `data/railway-owner.env`（600），脚本只写文件不打印值，setup/check JSON
  只包含 user_id/token_id/角色/状态。
- 浏览器验证使用本地 Playwright Chromium headless 打开生产 Dashboard；
  Token 通过密码输入框填入本标签页会话（`sessionStorage`），截图/JSON 不含
  Token；使用 `PLAYWRIGHT_BROWSERS_PATH` 与临时 `TMPDIR`。
- 不修改现有 scoped agent 用户或任何 Incident；owner 账号用于人工查看与
  审批，服务 Token 继续用于 provisioning。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| Owner admin user/Token | Railway `/api/v1/users` + `/tokens`（本地未入库 env） | `data/railway-owner-setup.json`, `data/railway-owner-check.json` |
| Dashboard owner access | production `/dashboard/`（Playwright） | `data/railway-dashboard-owner-smoke.json` |
| Operations docs | `docs/operations.md` owner bootstrap paragraph | docs link check |

## Baseline / reproduction

Feature baseline at 2026-12-23T02:42:00Z UTC in
`/mnt/data/Projects/Systems/03_aiops` on HEAD `ce9fb59` (clean worktree).
Railway users were `lanshi-dev-agent` and `lab-agent` only (no human/admin
account); machines `lab`/`lanshi-dev` online; 13 script-audit Incidents all
`RECEIVED`. Protected secret files and token values were not printed/committed
or included in evidence.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| Create owner admin + Token | Railway API `POST /api/v1/users` (`lanshi`, admin, global) and `POST /users/{id}/tokens` (`dashboard-owner`) using local service token | exit 0; user `USR-1803D30E77`, token `tok-17d214a7fa254fa0`; token stored only in local untracked `data/railway-owner.env` (600) | `data/railway-owner-setup.json` |
| Owner API verification | authenticated GET `/auth/whoami`, `/users`, `/machines`, `/incidents` | 200; whoami admin/user_token/global; users 3; machines lab+lanshi-dev online; incidents 13 all RECEIVED; token_in_output false | `data/railway-owner-check.json` |
| Production Dashboard Playwright smoke | headless Chromium opens Railway `/dashboard/`, fills owner Token, clicks save/refresh | exit 0; current user `lanshi（owner） · admin`; admin panel visible; contains lanshi-dev/lab/lanshi; no page/console errors; token_in_dom false | `data/railway-dashboard-owner-smoke.json` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . ...` | passed after final edit (exit 0; see log) | `data/docs-check-task034.log` |
| EPE check / verify | `/home/lanshi/.local/bin/epe check --root . --task TASK-034`; `/home/lanshi/.local/bin/epe verify --root . TASK-034` | verify passed; check blocked only by draft design owner approval (log) | `data/epe-check-task034.txt`, `data/epe-verify-task034.txt`, latest `engineering/evidence/RUN-*/evidence.json` |

## Risks / open questions

- `data/railway-owner.env` 保存真实管理员 Token（600、gitignored）；必须通过
  安全渠道保存在本地，轮换时在 Dashboard/API 吊销旧 Token 并更新本地文件。
- owner 账号为全局 admin；后续如有协作者应创建最小权限 operator/viewer 并
  设置 `machine_scope`，避免共享 owner Token。
- 13 个 script-audit Incidents 仍为 `RECEIVED`；本任务未代为审批/关闭，需
  仓库所有者通过 Dashboard 处置。
