---
schema_version: 1
id: TASK-016
type: Task
name: "Railway Docker deployment for lab and lanshi-dev central topology"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-016 — Railway Docker 部署与 lab / lanshi-dev 拓扑

Owner: dsh-pi
Protocol: v2
Type: feature
Tier: T2
Tooling: repo-native (client=DeepSeek Harness dsh-pi, date=2026-12-22)
Risk: medium
Design status: approved (repository owner explicit instruction in session, 2026-12-25; no EPE signature)
deployment topology pending owner confirmation of real addresses/secrets)
Implementation: implemented
Verification: passed (local checks; EPE design gate expected blocked; real Railway deploy not performed)
Evidence: unknown
Evidence refs: latest `engineering/evidence/EVIDENCE-018.yaml`
Supersedes: none
Superseded by: none

## Objective

按仓库所有者提出的部署构想，把本项目变为可直接在 Railway 上用 Docker
部署的控制面（Incident API + PostgreSQL + Dashboard），并明确 `lanshi-dev` 与
`lab` 两台机器的职责：Railway 运行中心 API/数据库/Dashboard；两台机器运行只读
盘点/脱敏扫描/心跳客户端推送报告，执行/StackStorm Runner 仍为独立部署单元。提供
Railway `PORT`/`DATABASE_URL` 兼容、启动时幂等迁移的容器入口、机器注册与用户
机器范围示例，以及 `lanshi-dev`/`lab` 机器注册示例；不连接真实主机、不提交真实
地址或密钥。

## Acceptance conditions

- AC-1: 根 `railway.json` 指定 Dockerfile builder（`deploy/Dockerfile`）、`/health` 健康检查与 `ON_FAILURE` 重启策略；Dockerfile 复制可执行 `deploy/entrypoint.sh` 并以它作为 CMD，Docker healthcheck 跟随 `$PORT`/默认 8080；`.dockerignore` 保持排除密钥/临时数据。
- AC-2: 入口脚本在 Railway 注入 `PORT` 时绑定 `0.0.0.0:$PORT`；优先 `AIOPS_DATABASE_URL`，否则使用 `DATABASE_URL`，否则回退本地 SQLite；PostgreSQL URL 先运行 `python -m aiops.migrate` 并设置 `AIOPS_SKIP_CREATE_ALL=1`，再 `exec uvicorn`。`postgres://`/`postgresql://` 自动规范化为 `postgresql+psycopg://`（Settings/db/migrate）；`aiops.main.run()` 支持 `PORT`/`AIOPS_HOST`。
- AC-3: 测试覆盖 `railway.json`/Dockerfile/entrypoint 结构、`sh -n` 语法、用临时 shim 模拟 `python`/`uvicorn` 的 Postgres 与 SQLite 启动路径（不启动真实服务）、URL 规范化/`DATABASE_URL` 回退、机器示例包含 `lanshi-dev` 与 `lab`。
- AC-4: 文档明确 Railway 步骤、环境变量名（无密钥值）、Postgres 引用、机器注册/机器范围用户、`lanshi-ms-7d99` 本机测试别名 `lanshi-dev` 的映射，以及 Railway 控制面与 `lanshi-dev`/`lab` 推送/执行职责边界（Railway 镜像不执行本机脚本；执行由本地 StackStorm/Wrapper/Runner）。
- AC-5: 全量 pytest、临时 PostgreSQL 3 个迁移幂等验证、文档链接检查、Compose/Railway 配置检查、任务/证据/EPE verify 记录并提交；真实 Railway 部署/域名/真实机地址未确认时如实标记未执行。

## Scope

- Target entities: `MOD-CORE`, `MOD-ORCHESTRATION`, `MOD-DASHBOARD`, `TASK-016`, `ADR-001`, `ADR-002`
- ChangeSet: `CHANGE-016`
- Write scope: `railway.json`, `README.md`, `docs/operations.md`, `docs/plans/TASK-016-railway-docker-lab-lanshi-dev.md`, `docs/plans/implementation/08-decisions/ADR-002-multi-user-multi-machine.md`, `deploy/Dockerfile`, `deploy/entrypoint.sh`, `deploy/docker-compose.yml`, `deploy/.env.example`, `deploy/machines.example.yaml`, `deploy/stackstorm/README.md`, `src/aiops/config.py`, `src/aiops/db.py`, `src/aiops/migrate.py`, `src/aiops/main.py`, `tests/test_railway_deploy.py`, `engineering/tasks/TASK-016.*`, `engineering/changesets/CHANGE-016.*`, `engineering/evidence/EVIDENCE-018.yaml`, `engineering/evidence/RUN-*/**`, `engineering/audit/events.jsonl`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`, `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`, `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline, `ADR-001` approved, `ADR-002` draft, `CONTRACT-INCIDENT-API` v1, `TASK-015` implemented, `AGENTS.md` current, `docs/plans/task-record.md` v2, `engineering/epe.yaml` schema-1

## Design notes (design → code)

- Railway 服务构建使用根 `railway.json` 指向 `deploy/Dockerfile`（build context 仓库根）；
  Dockerfile 复制 `deploy/entrypoint.sh`、chmod +x，CMD 指向该脚本；容器保持非 root
  `aiops` 用户、不包含 secrets；healthcheck 用 Python 读取 `PORT`。
- `deploy/entrypoint.sh` 用 POSIX sh：解析 DB URL；Postgres 时执行幂等迁移
  `python -m aiops.migrate --database-url "$AIOPS_DATABASE_URL"` 后导出
  `AIOPS_SKIP_CREATE_ALL=1`；最后 `exec uvicorn ... --port "${PORT:-8080}"`。
  Compose 保留其显式命令但 Docker 镜像默认 CMD 在 Railway 生效（Railway 不设置
  startCommand）。
- `config.normalize_database_url` 将 `postgres://`、`postgresql://` 规范为
  `postgresql+psycopg://`；`Settings.from_env` 支持 `AIOPS_DATABASE_URL` 或
  Railway `DATABASE_URL`；`db.create_db_engine` 与 `migrate.apply_migrations`
  使用同一规范化。`main.run` 读取 `AIOPS_HOST`（默认 127.0.0.1）与
  `PORT`/`AIOPS_PORT`（默认 8080）。
- 拓扑文档：Railway 控制面（Incident API/PostgreSQL/Dashboard）；`lanshi-dev`
  （本地开发/runner 主机，可运行 StackStorm/Wrapper 与 CLI 推送）；`lab`
  （推送 CLI/受控 runner 目标）。`data/machines.yaml` 本地测试机器增加
  `lanshi-dev` 别名；`deploy/machines.example.yaml` 改为 `lanshi-dev` + `lab`
  占位示例；真实地址/SSH 密钥由 Railway/本机 secret manager 注入。
- 机器注册/用户范围：Railway DB 首次部署通过 API/Dashboard 注册 `lanshi-dev`、
  `lab`，用 `/api/v1/users` 的 `machine_scope` 给协作者分配机器；Railway 上
  `/actions` 需要 manifest 在容器可读，执行 Action 仍由本地 Wrapper/Runner
  负责；Railway 设置 `AIOPS_PROD_SCRIPTS_ENABLED=false`。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `MOD-CORE` / URL/run | `src/aiops/config.py`, `db.py`, `migrate.py`, `main.py` | `tests/test_railway_deploy.py` |
| 容器入口 | `railway.json`, `deploy/Dockerfile`, `deploy/entrypoint.sh` | sh shim tests + compose config |
| 机器示例/拓扑 | `deploy/machines.example.yaml`, docs, ADR-002 | docs link check + YAML test |
| 迁移集成 | `migrations/postgres/0001_initial.sql`, `migrations/postgres/0002_multi_user_machines.sql`, `migrations/postgres/0003_machine_scope.sql` | ephemeral PostgreSQL integration test |

## Baseline / reproduction

Feature baseline at 2026-12-22T13:30:00Z UTC in
`/mnt/data/Projects/Systems/03_aiops` on HEAD `219c309` (clean worktree).
Dockerfile starts uvicorn hard-coded on port 8080, does not run migrations in
the default CMD, and does not normalize Railway-style `postgres://` URLs; no
`railway.json`; machine example uses generic local-host/host-a/host-b rather
than the owner's `lanshi-dev`/`lab` topology. Protected secret files were not
read, printed, hashed into evidence, or committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| Full pytest suite | `.venv/bin/pytest -q -o addopts='' --disable-warnings` (cwd repo root; 2026-12-22T13:49:57Z–13:50:03Z) | passed (exit 0; 98 passed, 3 skipped) | `data/full-pytest-task016.log` |
| Focused Railway/scope/API/persistence/dashboard tests | `.venv/bin/pytest -q -o addopts='' tests/test_railway_deploy.py tests/test_machine_scope.py tests/test_multi_user_machine.py tests/test_persistence.py tests/test_pack_and_dashboard.py --disable-warnings` (2026-12-22T13:50:03Z–13:50:06Z) | passed (exit 0; 24 passed, 1 skipped; includes entrypoint shims, URL normalization, machine examples) | `data/focused-task016.log` |
| Real machine scripts | `AIOPS_SCRIPT_MANIFEST=$PWD/data/scripts-manifest.yaml .venv/bin/pytest -q -o addopts='' tests/test_machine_scripts_real.py --disable-warnings` (2026-12-22T13:50:06Z–13:50:12Z) | passed (exit 0; 1 passed) | `data/machine-real-task016.log` |
| Ephemeral PostgreSQL migrations/API | docker `postgres:16-alpine` + `python -m aiops.migrate` with plain `postgres://` then `postgresql://` (both exit 0, Applied 3 migration file(s)); `test_postgres_migration_and_api_integration` passed (2026-12-22T13:30:34Z–13:30:35Z) | passed (exit 0; migration idempotency + 0003 machine_scope compatibility) | `data/postgres-task016.log` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . README.md SPEC.md docs/operations.md docs/plans/TASK-005-multi-user-multi-machine.md docs/plans/TASK-006-local-machine-onboarding.md docs/plans/TASK-007-script-audit-incidents.md docs/plans/TASK-008-local-script-dispositions.md docs/plans/TASK-009-machine-script-catalog.md docs/plans/TASK-010-masked-secret-scan.md docs/plans/TASK-011-incident-dashboard-disposition.md docs/plans/TASK-012-unreadable-duplicate-dispositions.md docs/plans/TASK-013-dashboard-browser-e2e.md docs/plans/TASK-014-machine-heartbeat.md docs/plans/TASK-015-machine-scoped-users.md docs/plans/TASK-016-railway-docker-lab-lanshi-dev.md docs/plans/implementation/08-decisions/ADR-002-multi-user-multi-machine.md docs/plans/implementation/08-decisions/README.md docs/plans/implementation/03-contracts/incident-api.md docs/plans/implementation/03-contracts/action-wrapper.md docs/plans/implementation/README.md migrations/README.md` | passed after final edit (exit 0; see log) | `data/docs-check-task016.log` |
| Compose config / JSON / shell / whitespace | `POSTGRES_PASSWORD=x AIOPS_API_TOKEN=y AIOPS_CALLBACK_SECRET=z docker compose -f deploy/docker-compose.yml config`; `python -m json.tool railway.json`; `sh -n deploy/entrypoint.sh`; `git diff --check` | passed (exit 0; no deployment) | recorded in this task record |
| EPE check / verify | `/home/lanshi/.local/bin/epe check --root . --task TASK-016`; `/home/lanshi/.local/bin/epe verify --root . TASK-016` | check blocked by draft design owner approval (log); verify passed with pytest-suite RUN evidence | `data/epe-check-task016.txt`, `data/epe-verify-task016.txt`, latest `engineering/evidence/RUN-*/evidence.json` |

## Risks / open questions

- 尚未获得 Railway 项目/域名、Postgres 服务名和 `lab`/`lanshi-dev` 真实地址、SSH 账号/密钥引用；本任务只落地可部署配置与文档，不实际创建 Railway 服务或连接主机。
- Railway 容器不承载本机脚本执行；Action Wrapper/StackStorm Runner 仍需独立部署在受控执行主机（如 `lanshi-dev`），Railway 只做中心控制面。
- Railway `DATABASE_URL` 内部/公共连接串的 SSL 参数由 Railway 提供，部署时需确认；`AIOPS_MACHINE_REGISTRY` 中的路径在 Railway 容器不可读时 action 目录返回 503，属预期。
