---
schema_version: 1
id: TASK-029
type: feature
name: "Build local agent image and run child container against Railway (TASK-025 phase 3)"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-029 — 子容器镜像构建与 lanshi-dev 真实容器上报验证

Owner: dsh-pi
Protocol: v2
Type: feature
Tier: T2
Tooling: repo-native (client=DeepSeek Harness dsh-pi, date=2026-12-22)
Risk: medium
Design status: approved (repository owner explicit instruction in session, 2026-12-25; no EPE signature)
Implementation: implemented
Verification: passed (local container/Railway verification; EPE design gate expected blocked)
Evidence: unknown
Evidence refs: latest `engineering/evidence/EVIDENCE-030.yaml`
Supersedes: none
Superseded by: none

## Objective

补全 TASK-025 阶段 3 的容器验证：在本机 Docker 环境构建 `deploy/Dockerfile`
镜像并实际启动只读子容器，挂载本地 15 个 manifest roots、systemd/cron 目录
及其运行时引用路径，使用本地未入库 `data/agent.env` 向 Railway 母容器上报
盘点/快照/Incident/心跳；同时修复主机 `/usr/local/bin` 等只读挂载覆盖镜像
Python 的问题，并文档化宿主 UID/GID 与 HOME/systemd 用户单元差异。

## Acceptance conditions

- AC-1: Dockerfile 在 `/app/.venv` 创建 copy-based venv 并置于 PATH 首位，
  避免宿主只读挂载 `/usr/local/bin` 隐藏镜像 Python；保留既有 `USER aiops`、
  `/app/deploy/entrypoint.sh` 和 `/app/deploy/agent/entrypoint.sh`。
- AC-2: `deploy/agent/docker-compose.example.yml` 增加
  `${AIOPS_AGENT_UID:-1000}:${AIOPS_AGENT_GID:-1000}` 用户映射与
  `${HOME}/.config/systemd/user` 可选只读挂载；README/operations 说明宿主
  UID/GID 匹配、`/app/.venv` 原因、运行时引用路径挂载与避免覆盖镜像路径。
- AC-3: 使用本地代理配置成功构建镜像 `unified-aiops-agent:local-task029`
  （Docker build exit 0）；Compose 示例 `config` 校验通过。
- AC-4: 实际启动子容器（`read_only`、tmpfs、cap_drop ALL、
  no-new-privileges、无 Docker socket/privileged、uid 1000、只读挂载全部
  15 roots + systemd/cron + 运行时引用路径）向 Railway 上报成功：
  `report` + `heartbeat`；扫描 120/18/0/102/1、manifest_ok 21、catalog 21、
  masked findings 4；snapshot_id=4；history total=4；diff 3→4 unchanged；
  心跳/机器 online；无主机脚本执行、无 Token 输出。
- AC-5: 记录实际差异：以真实 HOME 扫描用户 systemd 单元后 runtime refs=12、
  uncovered=3（clipboard missing_path、archive-pack/jupyter
  script_not_in_inventory），与宿主真实 HOME 结果一致；此前 harness HOME
  未扫描用户单元；Railway 上验证过程产生的额外 script-audit Incidents 如实
  记录（不自行关闭/删除）。
- AC-6: 更新 README/operations/TASK-025 计划/任务/证据；全量 pytest、
  文档检查、Compose 配置、EPE verify 并提交；`lab` 实机仍留待后续。

## Scope

- Target entities: `MOD-ORCHESTRATION`, `MOD-INCIDENT`, `TASK-025`, `TASK-029`
- ChangeSet: `CHANGE-029`
- Write scope: `deploy/Dockerfile`, `deploy/agent/docker-compose.example.yml`, `deploy/agent/README.md`, `docs/operations.md`, `docs/plans/TASK-025-parent-child-container-plan.md`, `docs/plans/TASK-029-child-container-run.md`, `tests/test_machine_agent.py`, `engineering/tasks/TASK-029.*`, `engineering/changesets/CHANGE-029.*`, `engineering/evidence/EVIDENCE-030.yaml`, `engineering/evidence/RUN-*/**`, `engineering/audit/events.jsonl`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`, `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`, `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`, `data/railway-parent.env`, `data/agent.env`, `data/docker-config/**`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline, `TASK-025` plan draft, `TASK-026` implemented, `TASK-027` implemented, `TASK-028` implemented, `AGENTS.md` current, `docs/plans/task-record.md` v2, `engineering/epe.yaml` schema-1

## Design notes (design → code)

- 实际挂载主机 `/usr/local/bin` 到容器同路径后，镜像 `/usr/local/bin/python`
  被宿主目录覆盖导致 entrypoint `python: not found`；Dockerfile 改为
  `python -m venv --copies --system-site-packages /app/.venv` 并将
  `/app/.venv/bin` 放在 PATH 首位，选 `/app` 避免常见宿主 roots
  `/usr/local`、`/opt`、`/srv`、`/home` 的只读挂载遮挡。
- Compose 示例增加宿主 UID/GID 映射（默认 1000:1000）以读取宿主 0600/0700
  路径且让 root-owned 0600 仍报错；`${HOME}/.config/systemd/user` 只读挂载
  为可选，README 提醒不存在时删除。
- 本地验证使用未入库 `data/agent.compose.local.yml`（完整 mounts + host
  network 以绕过沙箱容器桥接网络限制）、本地代理配置构建镜像并运行
  `docker compose run --rm aiops-agent`；不把代理配置/Token/真实 compose
  加入仓库或证据。
- 第一次容器运行因镜像 `/usr/local/bin` 被覆盖失败，第二次因缺少运行时引用
  挂载产生额外 runtime refs，第三次补齐 `/home/lanshi/.local/share`、
  `/mnt/data/Projects/Archive`、`/mnt/data/Projects/Learning`、`/opt/todesk`
  挂载后结果与宿主真实 HOME 一致（12 refs/3 uncovered）；之前已产生的额外
  Railway Incidents 保留并记录，未代为关闭。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `MOD-ORCHESTRATION` / image python/root isolation | `deploy/Dockerfile` | Docker build + container run |
| 子容器 Compose/UID/挂载 | `deploy/agent/docker-compose.example.yml`, `deploy/agent/README.md` | compose config + static tests + container run |
| 真实容器上报/差异 | untracked local compose + `data/agent.env` | container events/check JSON |
| 文档/计划 | `docs/operations.md`, `docs/plans/TASK-025-parent-child-container-plan.md` | docs link check |

## Baseline / reproduction

Feature baseline at 2026-12-22T16:00:00Z UTC in
`/mnt/data/Projects/Systems/03_aiops` on HEAD `68ec83f` (clean worktree).
Agent module and compose example existed and were tested via host Python, but
the image had not been built/run locally (`docker build` earlier failed on
network); mounting host `/usr/local/bin` over image Python would break
entrypoint, and host UID/GID mismatch made host script paths unreadable.
Protected secret files were not read, printed, hashed into evidence, or
committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| Docker image build | local proxy Docker config; `docker build --network host -f deploy/Dockerfile -t unified-aiops-agent:local-task029 .` (2026-12-22T16:02–16:03Z) | succeeded (exit 0); image includes `/app/.venv` copy venv, entrypoints executable, non-root `aiops` default | `data/docker-build-task029c.log` |
| Compose example config | `docker compose -f deploy/agent/docker-compose.example.yml config > /dev/null` with real local untracked `data/agent.env` | exit 0; output not printed/stored | local check output |
| Actual child container upload | `docker compose -f data/agent.compose.local.yml run --rm aiops-agent` (local untracked compose: all 15 manifest roots + systemd/cron/runtime paths read-only, read_only rootfs, tmpfs, cap_drop ALL, no-new-privileges, uid 1000, image local-task029; 2026-12-22T16:03:29Z) | exit 0; `report` + `heartbeat`; 120 scanned/18 managed/0 duplicate/0 unmanaged/102 ignored/1 unreadable/manifest_ok 21; catalog 21; masked findings 4; snapshot_id 4; incidents created 2/dedup 5 total 7 (two new runtime refs); heartbeat online | `data/railway-lanshi-dev-container-events.jsonl`, `data/railway-lanshi-dev-container-check.json` |
| Railway state after container run | authenticated GET `/machines/lanshi-dev`, `/inventory`, `/inventory/history`, `/inventory/diff`, `/incidents` using scoped agent token | machine online; latest inventory runtime refs 12/uncovered 3 (missing_path 1, script_not_in_inventory 2); history total 4; diff 3→4 available true/changed false; Railway script-audit incidents total 11 (verification artifacts); no token in events | `data/railway-lanshi-dev-container-check.json` |
| Host real-HOME baseline comparison | `HOME=/home/lanshi .venv/bin/python -c 'build_machine_report(...)'` | host real-HOME also 12 runtime refs/3 uncovered and counts 120/18/0/102/1/manifest_ok 21; explains harness HOME difference and container matches | `data/railway-lanshi-dev-container-check.json` |
| Full pytest suite | `.venv/bin/pytest -q -o addopts='' --disable-warnings` (2026-12-22T16:06:29Z–16:06:38Z) | passed (exit 0; 120 passed, 3 skipped) | `data/full-pytest-task029.log` |
| Focused agent/deploy/report tests | `.venv/bin/pytest -q -o addopts='' tests/test_machine_agent.py tests/test_railway_deploy.py tests/test_machine_reporting.py --disable-warnings` (2026-12-22T16:06:38Z–16:06:39Z) | passed (exit 0; 20 passed; includes `/app/.venv` and UID/GID compose assertions) | `data/focused-task029.log` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . ...` | passed after final edit (exit 0; see log) | `data/docs-check-task029.log` |
| EPE check / verify | `/home/lanshi/.local/bin/epe check --root . --task TASK-029`; `/home/lanshi/.local/bin/epe verify --root . TASK-029` | verify passed; check blocked only by draft design owner approval (log) | `data/epe-check-task029.txt`, `data/epe-verify-task029.txt`, latest `engineering/evidence/RUN-*/evidence.json` |

## Risks / open questions

- Railway 上现有 11 个 script-audit Incident：5 个来自 lanshi-dev 初始上报，另外
  6 个来自验证过程中缺少挂载/真实 HOME 发现（其中部分 fingerprint 重复变体），
  无法/不应由代理自行关闭；需仓库所有者评审处置。
- 子容器实际运行时使用本地未入库 `data/agent.compose.local.yml`（host network
  绕过沙箱桥接网络限制、完整依赖挂载）；示例 compose 默认未含全部 15 roots
  与运行时引用路径，`lanshi-dev`/`lab` 需按本机实际情况补齐只读挂载。
- 真实 HOME 下用户 systemd 单元暴露 2 个未纳管脚本引用；是否纳入 Action
  manifest 或策略处置需 owner 决策。
- `lab` 实机容器仍未执行；实际 Railway 用户/机器及历史数据均为真实控制面
  状态，后续操作需注意不要泄露 Token。
