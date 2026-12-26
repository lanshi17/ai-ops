---
schema_version: 1
id: TASK-028
type: feature
name: "Onboard lanshi-dev and scoped agent token against Railway parent (TASK-025 phase 3)"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-028 — lanshi-dev 机器注册、最小权限 Agent Token 与 Railway 端到端验证

Owner: dsh-pi
Protocol: v2
Type: feature
Tier: T2
Tooling: repo-native (client=DeepSeek Harness dsh-pi, date=2026-12-22)
Risk: medium
Design status: approved (repository owner explicit instruction in session, 2026-12-25; no EPE signature)
Implementation: implemented
Verification: passed (Railway/local agent verification; EPE design gate expected blocked)
Evidence: unknown
Evidence refs: latest `engineering/evidence/EVIDENCE-029.yaml`
Supersedes: none
Superseded by: none

## Objective

推进 TASK-025 阶段 3 的 `lanshi-dev` 部分：在已部署的 Railway 母容器上注册
`lanshi-dev` 机器，创建 `operator` + `machine_scope=["lanshi-dev"]` 的最小
权限 agent 用户及 Token，将 URL/Token 存入本机未入库 `data/agent.env`
（权限 600）；用本机真实 `machine_agent --once` 连续两轮上报盘点/快照/
Incident/心跳到 Railway，验证快照递增、diff、Incident 去重、Action 目录/
脚本/历史 API 和机器范围 403；确认子容器 Compose 能读取真实本地 env 配置。

## Acceptance conditions

- AC-1: Railway 注册机器 `lanshi-dev`（localhost/local/dev/tags/aliases，
  enabled）；创建 `lanshi-dev-agent` operator 用户且 `machine_scope=["lanshi-dev"]`；
  通过 `/users/{id}/tokens` 创建 Token 并只保存于本机未入库 `data/agent.env`
  （权限 600）；服务 Token 仍仅在本地 `data/railway-parent.env`，未打印任何
  Token 值或写入证据/仓库。
- AC-2: 首轮本机真实 `machine_agent --once`（覆盖本地 manifest/policy 路径）
  对 Railway 成功：事件 `report`/`heartbeat`；盘点 120/18/0/102/1、
  manifest_ok 21、catalog 21、masked findings 4、runtime 未覆盖 1；
  `snapshot_id=1`，创建 5 个 script-audit Incident；心跳 online。
- AC-3: 第二轮 `--once` 成功：`snapshot_id=2`，Incident `created=0,
  deduplicated=5`，`/inventory/history` total=2，`/inventory/diff` 1→2
  `available=true, changed=false`；`/scripts` 120、`/actions` 21
  (`catalog_source=inventory_report`)；输出无 Token。
- AC-4: 最小权限范围验证：agent Token 的 `/api/v1/machines` 仅返回
  `lanshi-dev`，`/machines/lab` 与 `/users` 返回 403；无越权读取/管理。
- AC-5: 子容器 Compose `docker compose -f deploy/agent/docker-compose.example.yml
  config` 可读取真实本地 `data/agent.env`（600）并成功校验；不启动/不执行
  主机脚本；实际 Docker 镜像构建仍受沙箱网络限制，`lab` 实机接入留待后续。
- AC-6: 更新 TASK-025/operations 文档，保存脱敏 setup/events/check 证据，
  文档链接检查、EPE verify 并提交；不含真实 Token/密钥。

## Scope

- Target entities: `MOD-ORCHESTRATION`, `MOD-INCIDENT`, `TASK-025`, `TASK-028`
- ChangeSet: `CHANGE-028`
- Write scope: `docs/operations.md`, `docs/plans/TASK-025-parent-child-container-plan.md`, `docs/plans/TASK-028-lanshi-dev-railway-agent.md`, `engineering/tasks/TASK-028.*`, `engineering/changesets/CHANGE-028.*`, `engineering/evidence/EVIDENCE-029.yaml`, `engineering/evidence/RUN-*/**`, `engineering/audit/events.jsonl`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`, `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`, `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`, `data/railway-parent.env`, `data/agent.env`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline, `TASK-025` plan draft, `TASK-026` implemented, `TASK-027` implemented, `AGENTS.md` current, `docs/plans/task-record.md` v2, `engineering/epe.yaml` schema-1

## Design notes (design → code)

- 通过 Railway 母容器 API（使用本地未入库服务 Token）注册机器和创建最小权限
  用户 `lanshi-dev-agent`（operator、`machine_scope=["lanshi-dev"]`），仅在
  本地未入库 `data/agent.env` 保存该用户 Token 与 URL，权限 600；服务 Token
  仅继续保存在 `data/railway-parent.env`。
- 本机真实 agent 运行与容器使用同一 `aiops.machine_agent` 模块/相同
  manifest `roots`/policy，但 Docker 镜像构建仍受当前沙箱网络限制，因此本轮
  以宿主机 Python 运行相同入口并静态/Compose 配置校验子容器；不伪造 `lab`
  机器数据。
- 两轮 `--once` 验证第一次创建快照/Incident、第二次确认快照递增与
  Incident 去重/diff unchanged；使用 agent Token 验证 `/machines` 裁剪及
  作用域外 403。
- 证据只包含 setup 元数据（不含 token 值）、事件输出摘要、检查 JSON 和
  Compose 配置检查结果；真实 Token 仅本地/服务端。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| Railway 机器/用户/Token | Railway API（机器 `lanshi-dev`、`lanshi-dev-agent`） | `data/railway-lanshi-dev-setup.json`, check JSON |
| 子容器 agent 模块 | `src/aiops/machine_agent.py`（已有 TASK-026） | `data/railway-lanshi-dev-agent-*.jsonl` / check JSON |
| 文档/权限边界 | `docs/operations.md`, `docs/plans/TASK-025-parent-child-container-plan.md` | docs link check |

## Baseline / reproduction

Feature baseline at 2026-12-22T15:48:00Z UTC in
`/mnt/data/Projects/Systems/03_aiops` on HEAD `636a6f6` (clean worktree).
Railway parent was deployed and empty (`machines_total=0`, `users_total=0`,
`incidents_total=0`); local `data/agent.env` still held placeholder values.
Protected secret files were not read, printed, hashed into evidence, or
committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| Railway machine/user/token setup | Railway API `POST /api/v1/machines`, `/api/v1/users`, `/users/{id}/tokens` with local service token; `data/agent.env` chmod 600 | exit 0; machine `lanshi-dev`; user `lanshi-dev-agent` (operator, scope `lanshi-dev`); token id `tok-1aa593ba23664630`; token value stored only locally and not printed | `data/railway-lanshi-dev-setup.json`, `data/agent.env` (local untracked) |
| First local agent run against Railway | `data/agent.env` token + `.venv/bin/python -m aiops.machine_agent --once` with local manifest/policy overrides | exit 0; events `report` (ok false, 120 scanned/18 managed/0 unmanaged/102 ignored/1 unreadable/manifest_ok 21, snapshot 1, incidents created 5) and `heartbeat` (online) | `data/railway-lanshi-dev-agent-events.jsonl`, `data/railway-lanshi-dev-agent-check.json` |
| Second agent run + dedup/diff | same command again | exit 0; snapshot 2; incidents total 5/created 0/deduplicated 5; history total 2; diff 1→2 available true/changed false; no token in output | `data/railway-lanshi-dev-agent-events-run2.jsonl`, `data/railway-lanshi-dev-agent-check-run2.json` |
| Scoped API checks | GET `/machines`, `/machines/lanshi-dev`, `/machines/lab`, `/users`, `/scripts`, `/actions`, `/inventory/history`, `/inventory/diff` using scoped agent token | 200 for in-scope; `/machines` only `lanshi-dev`; `/machines/lab` 403; `/users` 403; scripts 120; actions 21 inventory_report; history 2; diff unchanged | `data/railway-lanshi-dev-agent-check.json`, `data/railway-lanshi-dev-agent-check-run2.json` |
| Agent compose config with real local env | `POSTGRES_PASSWORD=x AIOPS_API_TOKEN=y AIOPS_CALLBACK_SECRET=z docker compose -f deploy/agent/docker-compose.example.yml config > /dev/null` | passed (exit 0; output not printed/stored; no secrets in evidence) | local check output |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . ...` | passed after final edit (exit 0; see log) | `data/docs-check-task028.log` |
| EPE check / verify | `/home/lanshi/.local/bin/epe check --root . --task TASK-028`; `/home/lanshi/.local/bin/epe verify --root . TASK-028` | verify passed; check blocked only by draft design owner approval (log) | `data/epe-check-task028.txt`, `data/epe-verify-task028.txt`, latest `engineering/evidence/RUN-*/evidence.json` |

## Risks / open questions

- 本轮用宿主机 Python 运行同一 agent 模块完成 Railway 端到端验证；Docker 镜像
  实际构建/容器启动仍需可访问包源的 Docker 环境（本沙箱此前 PyPI TLS 失败）。
- `data/agent.env` 保存真实 scoped Token（600、gitignored）；不得提交/打印；
  如轮换需更新本地文件及 Railway 用户 Token。
- `lab` 尚未注册/接入，且其真实脚本路径、manifest/policy 需在 lab 本机准备；
  本轮不伪造 lab 数据。
- Railway 快照/Incident 现在包含 lanshi-dev 上报的脱敏盘点元数据/路径
  （无脚本原文/凭据值）；这是现有报告契约，若要求路径也不离开本机需另开
  脱敏汇总模式。
