---
schema_version: 1
id: TASK-027
type: feature
name: "Railway PostgreSQL and parent aiops-api deployment (TASK-025 phase 2)"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-027 — Railway PostgreSQL 与母容器 `aiops-api` 部署（TASK-025 阶段 2）

Owner: dsh-pi
Protocol: v2
Type: feature
Tier: T2
Tooling: repo-native (client=DeepSeek Harness dsh-pi, date=2026-12-22)
Risk: medium
Design status: approved (repository owner explicit instruction in session, 2026-12-25; no EPE signature)
Implementation: implemented
Verification: passed (deployment checks; EPE design gate expected blocked)
Evidence: unknown
Evidence refs: latest `engineering/evidence/EVIDENCE-028.yaml`
Supersedes: none
Superseded by: none

## Objective

完成 TASK-025 阶段 2：在 Railway 项目 `unified-aiops` 中创建 PostgreSQL
服务并部署母容器 `aiops-api`（现有 `deploy/Dockerfile` + `deploy/entrypoint.sh`），
注入数据库引用、服务认证/回调密钥和 Dashboard URL（密钥值仅保存于本地
gitignored 文件/ Railway 环境变量，不写入仓库或证据），验证迁移、健康检查、
Dashboard、OpenAPI 和服务 Token 认证；记录 CLI 部署与 `railway.json`
兼容性的实际问题与解决方式。

## Acceptance conditions

- AC-1: Railway 项目 `unified-aiops` 包含运行中的 PostgreSQL 服务和
  `aiops-api` 服务；`aiops-api` 部署状态 SUCCESS，构建使用
  `deploy/Dockerfile`，健康检查 `/health`（30s）与 `ON_FAILURE/5` 重启策略
  生效。
- AC-2: `aiops-api` 环境变量包含 Postgres `DATABASE_URL` 引用、本地生成的
  `AIOPS_API_TOKEN` / `AIOPS_CALLBACK_SECRET` / `AIOPS_WEBHOOK_TOKEN`、
  `AIOPS_PROD_SCRIPTS_ENABLED=false`、`AIOPS_SKIP_CREATE_ALL=1` 和 Dashboard
  URL；密钥值只存在于本地未入库 `data/railway-parent.env`（600）和 Railway
  服务变量；变量列表检查不输出值。
- AC-3: 部署日志显示 `Applied 4 migration file(s)` 和 Uvicorn 启动；公开
  `/health` 返回 200 且 `database: ok`，`/dashboard/` 与 `/openapi.json`
  返回 200；服务 Token 调用 `/api/v1/auth/whoami` 为 admin/service_token；
  初始 machines/incidents API 返回 200 且为空；响应/证据不含 Token。
- AC-4: 针对 CLI 创建服务未自动应用 `railway.json` 的问题，使用 Railway API
  设置 `dockerfilePath`/healthcheck/restartPolicy 并重新部署成功；文档记录
  该部署注意点和 `railway.json`/IaC 状态。
- AC-5: 更新 TASK-025 进度与操作文档；保存脱敏部署摘要/日志证据；文档检查、
  EPE verify 并提交；本机/`lab` 子容器实机运行、用户/机器注册与远程执行侧
  接入仍留待 TASK-025 阶段 3–4。

## Scope

- Target entities: `MOD-ORCHESTRATION`, `TASK-025`, `TASK-027`
- ChangeSet: `CHANGE-027`
- Write scope: `docs/operations.md`, `docs/plans/TASK-025-parent-child-container-plan.md`, `docs/plans/TASK-027-railway-parent-deployment.md`, `engineering/tasks/TASK-027.*`, `engineering/changesets/CHANGE-027.*`, `engineering/evidence/EVIDENCE-028.yaml`, `engineering/evidence/RUN-*/**`, `engineering/audit/events.jsonl`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`, `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`, `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`, `data/railway-parent.env`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline, `TASK-025` plan draft, `TASK-026` implemented, `AGENTS.md` current, `docs/plans/task-record.md` v2, `engineering/epe.yaml` schema-1

## Design notes (design → code)

- 使用已登录的 Railway CLI 创建数据库服务 `railway add --database postgres
  --json`（未打印/未提交返回的凭据），再创建 `aiops-api` 服务；数据库连接
  通过变量引用 `DATABASE_URL=${{Postgres.DATABASE_URL}}` 注入，避免把数据库
  URL 写入文件或日志。
- 生成服务 Token/回调密钥/Webhook Token 到 `data/railway-parent.env`
  （600，gitignored），通过 CLI `--stdin` 写入 Railway 服务变量；检查只输出
  变量名列表。
- 第一次 `railway up --service aiops-api` 使用 Railpack 并因无 start command
  失败：CLI-created service 未自动采用 `railway.json` 的 Dockerfile 配置；
  通过 Railway GraphQL `serviceInstanceUpdate` 设置 `dockerfilePath=
  deploy/Dockerfile`、`healthcheckPath=/health`、`healthcheckTimeout=30`、
  `restartPolicyType=ON_FAILURE`、`restartPolicyMaxRetries=5`，重新
  `railway up --service aiops-api --detach` 部署成功。
- 用 Railway 生成公开域名并写入 `AIOPS_DASHBOARD_URL`；通过公开 HTTPS
  endpoint 和本地未入库 Token 验证 health/dashboard/openapi/whoami/
  machines/incidents；保存脱敏摘要、日志片段和检查 JSON 作为证据。
- 阶段 3 仍需在真实本地容器环境运行子容器（沙箱 Docker 构建受限）、注册
  `lanshi-dev`/`lab` 机器并验证端到端上报；阶段 4 做最终回归/文档收口。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `MOD-ORCHESTRATION` / Railway parent | Railway project `unified-aiops`（Postgres + aiops-api） | deploy summary/logs/HTTPS checks |
| 部署文档/计划 | `docs/operations.md`, `docs/plans/TASK-025-parent-child-container-plan.md`, 本任务记录 | docs link check |
| 密钥边界 | local `data/railway-parent.env` + Railway service variables | variable key check; no secrets in git/evidence |

## Baseline / reproduction

Feature baseline at 2026-12-22T15:36:00Z UTC in
`/mnt/data/Projects/Systems/03_aiops` on HEAD `3ad6289` (clean worktree).
Railway project `unified-aiops` existed with zero services; no PostgreSQL or
`aiops-api` deployment. Protected secret files were not read, printed, hashed
into evidence, or committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| Railway Postgres service | `railway add --database postgres --json`; `railway status --json`; `railway service list --json` | exit 0; `Postgres` service id `67440c76-5ad2-48ba-8d8e-422eef690aa0`, deployment SUCCESS, volume/postgres running | `data/railway-parent-deploy-summary.json` |
| Railway `aiops-api` service + variables | `railway add --service aiops-api --json`; `railway variable set ... --skip-deploys`; variable key listing (names only) | exit 0; service id `9de0e119-5a66-43f2-ae82-d6e5d5e1d5b3`; keys include `DATABASE_URL`, `AIOPS_API_TOKEN`, `AIOPS_CALLBACK_SECRET`, `AIOPS_WEBHOOK_TOKEN`, `AIOPS_PROD_SCRIPTS_ENABLED`, `AIOPS_SKIP_CREATE_ALL`, `AIOPS_REPOSITORY_ROOT`, `AIOPS_DASHBOARD_URL`; no values recorded in summary/evidence | `data/railway-parent-deploy-summary.json`; secret values only in local untracked file/Railway |
| Service build conflict + fix | first `railway up --service aiops-api --detach --json` failed in Railpack (no start command); GraphQL `serviceInstanceUpdate` set dockerfile/health/restart; redeploy `railway up --service aiops-api --detach --json` (2026-12-22T15:43–15:45Z) | first deployment FAILED; `serviceInstanceUpdate` returned `true`; redeploy exit 0, deployment id `bfea3979-e5c2-470b-87f1-6fc347b2e89d`, final status `SUCCESS` | `data/railway-parent-deploy-summary.json`, deployment logs excerpt |
| Railway parent deployment logs | `railway logs --service aiops-api --deployment bfea3979-e5c2-470b-87f1-6fc347b2e89d --lines 200` | contains `Applied 4 migration file(s)`, `Application startup complete`, `Uvicorn running on http://0.0.0.0:8080`, healthcheck succeeded, `/health`, `/dashboard/`, `/openapi.json` 200 | `data/railway-parent-deploy.log` |
| Railway public endpoint checks | `railway domain --service aiops-api --json`; `curl` `/health`, `/dashboard/`, `/openapi.json`; authenticated `/api/v1/auth/whoami`, `/api/v1/machines`, `/api/v1/incidents` | domain `https://aiops-api-production.up.railway.app`; health 200 (`database: ok`), dashboard 200 (12019 bytes), openapi 200; whoami admin/service_token; machines/incidents 200 empty; `token_in_output=false` | `data/railway-parent-check.json`, `data/railway-domain-api.json` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . ...` | passed after final edit (exit 0; see log) | `data/docs-check-task027.log` |
| EPE check / verify | `/home/lanshi/.local/bin/epe check --root . --task TASK-027`; `/home/lanshi/.local/bin/epe verify --root . TASK-027` | verify passed; check blocked only by draft design owner approval (log) | `data/epe-check-task027.txt`, `data/epe-verify-task027.txt`, latest `engineering/evidence/RUN-*/evidence.json` |

## Risks / open questions

- `railway.json` Config as Code is deprecated by Railway and was not picked up by `railway up` for a CLI-created service; current deployment uses service instance settings via API. A future migration to the Railway IaC authoring file needs the `railway` npm package/runner and should be reviewed before replacing `railway.json`.
- 密钥值保存在本地未入库 `data/railway-parent.env` 和 Railway 服务变量；轮换时需同步更新本地文件与 Railway 变量并重新部署，不应写入仓库/聊天/日志。
- 尚未创建 Railway 用户/机器记录，也未运行本机或 `lab` 子容器；阶段 3 需在受控本机 Docker 环境验证真实容器挂载与上报（当前沙箱镜像构建网络受限）。
- 公开 Railway URL 已可访问（/health、/dashboard）；当前服务 Token 为全局管理员，后续应为子容器创建最小权限用户/机器范围 Token。
