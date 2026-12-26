---
schema_version: 1
id: TASK-031
type: feature
name: "Lab-frp child container onboarding and executable symlink classification"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-031 — lab-frp 子容器纳管与二进制符号链接归类

Owner: dsh-pi
Protocol: v2
Type: feature
Tier: T2
Tooling: repo-native (client=DeepSeek Harness dsh-pi, date=2026-12-22)
Risk: medium
Design status: approved (repository owner explicit instruction in session, 2026-12-25; no EPE signature)
Implementation: implemented
Verification: passed (lab/Railway/local checks; EPE design gate expected blocked)
Evidence: unknown
Evidence refs: latest `engineering/evidence/EVIDENCE-032.yaml`
Supersedes: none
Superseded by: none

## Objective

使用仓库所有者提供的 `ssh lab-frp` 访问，完成 TASK-025 阶段 3 的 `lab`
机器纳管：在 Railway 注册 `lab` 机器与最小权限 `lab-agent`（scope
`["lab"]`）；在 lab 本机创建未入库清单（7 Actions）、策略（34 条规则）和
600 权限 agent env；传输已构建镜像并以只读、非 root、无 privileged/Docker
socket 的容器执行 `--once` 上报盘点/快照/Incident/心跳；验证 scope 403。
同时修复 lab 运行时审计发现的二进制符号链接归类（`/usr/local/bin/frpc ->
/usr/local/frpc`），避免外部可执行 symlink 被误报未覆盖。

## Acceptance conditions

- AC-1: 通过 `ssh lab-frp`（主机 `yangzs-optiplextowerplus7020`，用户
  `yangzs`）读取信息；不修改主机运维脚本、不执行 Action、不读取受保护凭据
  文件；lab 本机仅创建 `~/.config/aiops/` 下的未入库清单/策略/agent.env
  （env 600）。
- AC-2: Railway 注册机器 `lab`（`name=lab-frp`、`address=lab-frp`、
  `transport=ssh`、`environment=lab`、别名 `lab-frp`）与 `lab-agent`
  operator 用户（`machine_scope=["lab"]`）；用户 Token 只写入 lab 本机
  agent.env，不打印/不入库/不入证据。
- AC-3: lab 清单 roots 覆盖 `/home/yangzs/scripts`、`my-mihomo/scripts`、
  `my-mihomo/home/scripts`、`.local/bin`、`/usr/local/bin`、`/usr/local/sbin`
  和 `/home/yangzs/.config/netroute/netroute.py`；7 个 Actions（network.status/
  network.repair_dry_run/mihomo.stack.check/cli.tools.check/cli.tools.update/
  host.auto_clean.apply/system.update.run）manifest_ok 7；策略 34 条使
  39 scanned / 5 managed / 34 ignored / 0 duplicate / 0 unmanaged /
  0 unreadable，catalog 7；脱敏凭据扫描 3 条 proxy-panel findings 并归类
  `security_blocked`。
- AC-4: `runtime_binding._classify` 将指向非脚本可执行文件的符号链接归类
  `symlink_external_tool`（不告警），指向脚本的 symlink 仍 `symlink_other`
  未覆盖；单元测试覆盖并更新操作文档；lab 运行时审计 refs 9、uncovered 0、
  `runtime_ok=true`（精确只读挂载 netroute.py、frpc 和 uv tool 目标文件，
  不挂载 netroute config/certs 或 SSH 私钥）。
- AC-5: lab 容器 `--once` 上报成功：事件 `report`/`heartbeat`；snapshot_id=5
  （全局序列；lab history 首快照）、2 个 high `ScriptSecurityBlocked`
  Incidents、心跳/机器 online；`lab-agent` 的 `/machines` 只返回 `lab`，
  `/machines/lanshi-dev` 与 `/users` 返回 403；Railway 现有 lanshi-dev 记录
  未被修改。
- AC-6: 更新 TASK-025 计划收口、文档/任务/证据、全量 pytest、聚焦测试、
  文档链接检查、EPE verify 并提交；Railway 上累计 script-audit Incidents
  保持 RECEIVED 未处置，lab 主机不改脚本。

## Scope

- Target entities: `MOD-ORCHESTRATION`, `MOD-INCIDENT`, `TASK-025`, `TASK-031`
- ChangeSet: `CHANGE-031`
- Write scope: `src/aiops/runtime_binding.py`, `tests/test_script_management.py`, `docs/operations.md`, `docs/plans/TASK-025-parent-child-container-plan.md`, `docs/plans/TASK-031-lab-container-onboarding.md`, `engineering/tasks/TASK-031.*`, `engineering/changesets/CHANGE-031.*`, `engineering/evidence/EVIDENCE-032.yaml`, `engineering/evidence/RUN-*/**`, `engineering/audit/events.jsonl`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`, `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`, `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`, `data/railway-parent.env`, `data/agent.env`, `data/docker-config/**`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline, `TASK-025` plan draft, `TASK-026`–`TASK-030` implemented, `AGENTS.md` current, `docs/plans/task-record.md` v2, `engineering/epe.yaml` schema-1

## Design notes (design → code)

- 用 `ssh lab-frp` 只读探查 lab 脚本目录/系统单元；创建 lab 本机
  `~/.config/aiops/` 清单/策略/agent.env 后，用本地构建镜像经 SSH 传输到
  lab 并运行容器（不把应用代码/密钥目录复制进仓库）。
- lab 的运行时引用包含 `/usr/local/bin/frpc -> /usr/local/frpc`（ELF 静态
  可执行文件，非脚本）。原审计把所有非 uv-tools symlink 归为
  `symlink_other`（未覆盖），因此 `_classify` 增加：symlink 目标为文件且
  `_looks_like_script` 为 false 时归为 `symlink_external_tool`，脚本 symlink
  仍为 `symlink_other`；配套单元测试与操作文档。
- lab 挂载采取最小化文件/目录：不挂载 `/home/yangzs/.config/netroute/` 整
  目录（含 config.toml/certs），只挂载 netroute.py；不挂载 `.local/share`
  整目录，只挂载两个 uv tool 可执行目标；不挂载 SSH/凭据目录。
- lab 本机配置与证据不含 Token 明文；Token 通过 stdin 写入 lab agent.env
  600，Railway API 查询使用本地服务 Token 或 lab 容器环境变量且不输出。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `MOD-ORCHESTRATION` / runtime symlink classification | `src/aiops/runtime_binding.py` | `tests/test_script_management.py` |
| `MOD-INCIDENT` / lab machine/scope | Railway API（机器 `lab`、用户 `lab-agent`） | `data/railway-lab-check.json`, `data/railway-lab-scope-check.json` |
| Lab 子容器运行 | lab 本机 `~/.config/aiops/` + 镜像 `unified-aiops-agent:local-task029` | `data/railway-lab-agent-events.jsonl`, lab inventory/runtime JSON |
| 文档/计划 | `docs/operations.md`, `docs/plans/TASK-025-parent-child-container-plan.md` | docs link check |

## Baseline / reproduction

Feature baseline at 2026-12-22T16:30:00Z UTC in
`/mnt/data/Projects/Systems/03_aiops` on HEAD `8af90b6` (clean worktree).
Railway had `lanshi-dev` registered/verified but no `lab` machine/user;
`lab-frp` had Python/Docker and scripts but no AIOps config. Runtime classification
treated symlink to a non-script binary as `symlink_other` (uncovered). Protected
secret files were not read, printed, hashed into evidence, or committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| SSH lab probe | `ssh -o BatchMode=yes lab-frp ...` read-only hostname/user/os/dirs/systemd units | reachable; `yangzs` uid 1000; Ubuntu 26.04; Docker present; scripts under `/home/yangzs/scripts`, `my-mihomo/...`, `.local/bin`, `/usr/local/bin` | recorded in this task/evidence |
| Runtime symlink unit tests | `.venv/bin/pytest -q -o addopts='' tests/test_script_management.py --disable-warnings` | passed (9 passed); binary symlink classified `symlink_external_tool`, script symlink stays `symlink_other` | `data/focused-task031.log` |
| Lab inventory/secret scan | lab container `python -m aiops.script_inventory` / `secret_scan` with manifest/policy and read-only mounts | 39 scanned/5 managed/34 ignored/0 duplicate/0 unmanaged/0 unreadable/manifest_ok 7/catalog 7; 3 masked proxy-panel findings | `data/lab-inventory-initial.json`, `data/lab-inventory-policy.json`, `data/lab-secret-scan-initial.json` |
| Lab runtime audit | rebuilt image transferred to lab; lab container `python -m aiops.runtime_binding` with precise read-only mounts | refs 9/uncovered 0; classes binary 2, managed 1, policy_ignored 3, symlink_external_tool 3; runtime_ok true | `data/lab-runtime-initial.json`, `data/lab-runtime-final.json`, `data/lab-image-load-task031b.log` |
| Lab container report/heartbeat | lab container `entrypoint.sh --once` with lab agent.env (600) against Railway (2026-12-22T16:50:52Z–16:51:02Z) | exit 0; `report`: snapshot_id 5, counts 39/5/34/0/0/0, manifest_ok 7, catalog 7, masked findings 3, runtime_ok true, incidents created 2; `heartbeat`: online | `data/railway-lab-agent-events.jsonl`, `data/railway-lab-check.json` |
| Lab scoped token check | lab container `python -c ...` using lab agent.env against Railway | `/machines` only `lab`; `/machines/lanshi-dev` 403; `/users` 403; whoami operator scope `["lab"]` | `data/railway-lab-scope-check.json`, `data/railway-lab-setup.json` |
| Full pytest suite | `.venv/bin/pytest -q -o addopts='' --disable-warnings` (2026-12-22T16:52:10Z–16:52:19Z) | passed (exit 0; 120 passed, 3 skipped) | `data/full-pytest-task031.log` |
| Focused runtime/agent/scope tests | `.venv/bin/pytest -q -o addopts='' tests/test_script_management.py tests/test_machine_agent.py tests/test_machine_scope.py --disable-warnings` (2026-12-22T16:52:19Z–16:52:20Z) | passed (exit 0; 18 passed) | `data/focused-task031.log` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . ...` | passed after final edit (exit 0; see log) | `data/docs-check-task031.log` |
| EPE check / verify | `/home/lanshi/.local/bin/epe check --root . --task TASK-031`; `/home/lanshi/.local/bin/epe verify --root . TASK-031` | verify passed; check blocked only by draft design owner approval (log) | `data/epe-check-task031.txt`, `data/epe-verify-task031.txt`, latest `engineering/evidence/RUN-*/evidence.json` |

## Risks / open questions

- Railway 上累计 13 个 script-audit Incidents（lanshi-dev 11 + lab 2）均为
  `RECEIVED`，等待仓库所有者评审处置；未自行关闭/删除。
- lab 的清单（7 Actions）和策略（34 条）是 lab 本机未入库配置；后续 lab
  新增脚本/服务需更新本机 policy 或 manifest，并把变更/证据记录回仓库。
- lab 的 `/home/yangzs/.config/netroute` 含 config/certs，已避免整目录挂载，
  仅挂载 `netroute.py`；lab 的 SSH 私钥/凭据未读取或传输。
- `ssh lanshidev` 最初在当前沙箱 DNS 无法解析（`ssh -G` 仅显示 user lanshi/
  hostname lanshidev/port 22）；已按 TASK-032 通过本机 SSH 配置映射到
  FRP 隧道入口 `134.175.233.145:20022` 和 `home_ed25519` 验证成功，目标即
  本机 `lanshi-MS-7D99`（lanshi-dev）。本机路径与 SSH 方式现在均可用。
