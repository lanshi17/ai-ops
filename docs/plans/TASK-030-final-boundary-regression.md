---
schema_version: 1
id: TASK-030
type: feature
name: "Final sensitive-boundary verification and regression closeout (TASK-025 phase 4)"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-030 — 敏感边界核对与回归收口（TASK-025 阶段 4）

Owner: dsh-pi
Protocol: v2
Type: feature
Tier: T2
Tooling: repo-native (client=DeepSeek Harness dsh-pi, date=2026-12-22)
Risk: medium
Design status: approved (repository owner explicit instruction in session, 2026-12-25; no EPE signature)
Implementation: implemented
Verification: passed (local boundary/regression checks; EPE design gate expected blocked)
Evidence: unknown
Evidence refs: latest `engineering/evidence/EVIDENCE-031.yaml`
Supersedes: none
Superseded by: none

## Objective

执行 TASK-025 阶段 4 的边界与回归收口：核对真实 Token 未进入 Git 跟踪内容、
本地敏感文件均被 gitignore 且未跟踪、无跟踪私钥标记；核对实际构建的镜像内
不含本地 manifest/policy/env 文件且以 `/app/.venv/bin/python`、`aiops` 用户
运行；复核 Railway 母容器仍健康、全部测试/三个 Compose 配置通过；更新
TASK-025 计划状态，明确剩余仅 `lab` 实机接入（外部信息缺失）和 Railway 上
验证产生的额外 Incident 需所有者决策。

## Acceptance conditions

- AC-1: 本地密钥边界检查：统计 `data/railway-parent.env` 与 `data/agent.env`
  中 4 个真实 Token/密钥值（值不输出），确认在全部 Git 跟踪文件中出现 0 次；
  确认 `data/agent.env`、`data/railway-parent.env`、`data/docker-config/config.json`、
  `data/agent.compose.local.yml` 均 gitignored 且未跟踪；跟踪文件中无私钥标记。
- AC-2: 容器镜像边界检查：以镜像 `unified-aiops-agent:local-task029` 启动
  检查，镜像内不存在 `/app/data/agent.env`、`/app/data/scripts-manifest.yaml`、
  `/app/data/scripts-inventory-policy.yaml`、`/app/data/railway-parent.env`；
  `python` 解析为 `/app/.venv/bin/python`，默认用户为 `aiops`。
- AC-3: Railway 母容器最终检查：公开 `/health` 200 且 `database: ok`、
  `/dashboard/` 200、`/openapi.json` 200。
- AC-4: 完整 pytest 回归通过；parent Compose、agent 示例 Compose 与本地
  未入库 agent compose 配置均 `config` 校验 exit 0；`git diff --check` 通过。
- AC-5: 更新 TASK-025 阶段 4 进度与任务/证据记录，文档链接检查、EPE verify
  并提交；不修改主机脚本、`lab` 数据、已产生的 Railway Incident 或真实密钥。

## Scope

- Target entities: `MOD-ORCHESTRATION`, `TASK-025`, `TASK-030`
- ChangeSet: `CHANGE-030`
- Write scope: `docs/plans/TASK-025-parent-child-container-plan.md`, `docs/plans/TASK-030-final-boundary-regression.md`, `engineering/tasks/TASK-030.*`, `engineering/changesets/CHANGE-030.*`, `engineering/evidence/EVIDENCE-031.yaml`, `engineering/evidence/RUN-*/**`, `engineering/audit/events.jsonl`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`, `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`, `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`, `data/railway-parent.env`, `data/agent.env`, `data/docker-config/**`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline, `TASK-025` plan draft, `TASK-026` implemented, `TASK-027` implemented, `TASK-028` implemented, `TASK-029` implemented, `AGENTS.md` current, `docs/plans/task-record.md` v2, `engineering/epe.yaml` schema-1

## Design notes (design → code)

- 仅使用只读检查和现有本地未入库凭据文件进行“值是否出现在跟踪文件”比对，
  不输出任何密钥值；不扫描/读取受保护 `linxi-chat-secrets.env` 等文件。
- 以本地已构建镜像执行最小 `sh` 检查（不存在本地敏感文件、python/用户解析），
  结果写入脱敏 JSON；不向镜像写入任何东西。
- 复核 Railway 公开端点；再次运行全量 pytest 与三个 Compose `config` 检查；
  不重启/修改 Railway 服务，不处置已有 11 个 script-audit Incidents。
- 计划文档明确 `lab` 实机仍未接入；本轮不编造 lab 主机数据。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `TASK-030` 边界核对 | 本地只读检查脚本（临时运行时命令） | `data/boundary-task030.json`, `data/container-boundary-task030.out` |
| 回归收口 | 既有测试/Compose 配置 | `data/full-pytest-task030.log`, compose config exits |
| 计划收口 | `docs/plans/TASK-025-parent-child-container-plan.md` | docs link check |

## Baseline / reproduction

Feature baseline at 2026-12-22T16:08:00Z UTC in
`/mnt/data/Projects/Systems/03_aiops` on HEAD `11e5888` (clean worktree).
TASK-025 phases 1–3 were implemented/deployed for Railway parent and
`lanshi-dev`; phase 4 boundary/regression closeout had not yet been recorded.
Protected files were not read, printed, hashed into evidence, or committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| Secret/repo/container boundary checks | local Python read-only checks + `docker run --rm --entrypoint sh unified-aiops-agent:local-task029 ...` | passed (exit 0); 4 secret values checked, 0 found in tracked files; local secret/config files gitignored and untracked; no private key markers; image has no local manifest/policy/env, `python=/app/.venv/bin/python`, `user=aiops` | `data/boundary-task030.json`, `data/container-boundary-task030.out` |
| Railway parent final health | authenticated/public HTTPS GET `/health`, `/dashboard/`, `/openapi.json` | 200, 200, 200; health `database: ok` | `data/railway-parent-final-check.json` |
| Full pytest regression | `.venv/bin/pytest -q -o addopts='' --disable-warnings` (2026-12-22T16:10:12Z–16:10:21Z) | passed (exit 0; 120 passed, 3 skipped) | `data/full-pytest-task030.log` |
| Compose configs/whitespace | parent `deploy/docker-compose.yml`, agent `deploy/agent/docker-compose.example.yml`, local untracked agent compose `config`; `git diff --check` | all exit 0 | local check output |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . ...` | passed after final edit (exit 0; see log) | `data/docs-check-task030.log` |
| EPE check / verify | `/home/lanshi/.local/bin/epe check --root . --task TASK-030`; `/home/lanshi/.local/bin/epe verify --root . TASK-030` | verify passed; check blocked only by draft design owner approval (log) | `data/epe-check-task030.txt`, `data/epe-verify-task030.txt`, latest `engineering/evidence/RUN-*/evidence.json` |

## Risks / open questions

- `lab` 实机尚未接入：缺少 lab 主机地址/SSH 接入与本机 manifest/policy/roots；
  需仓库所有者在 lab 本机准备这些本地文件后运行子容器并记录证据。
- Railway 上现有 11 个 script-audit Incidents（含 lanshi-dev 真实发现与验证
  过程产生的额外运行时发现），需仓库所有者决定处置/关闭；代理未关闭或删除。
- 目前所有本地敏感 Token/密钥仅存在于本机未入库文件与 Railway 服务变量；
  轮换时需同步更新并保持 600 权限/不打印。
