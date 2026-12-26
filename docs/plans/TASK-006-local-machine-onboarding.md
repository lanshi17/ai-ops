---
schema_version: 1
id: TASK-006
type: Task
name: "Local machine onboarding and script report upload"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-006 — 本机纳管与脚本报告上报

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
Evidence refs: latest `engineering/evidence/EVIDENCE-008.yaml`
Supersedes: none
Superseded by: none

## Objective

在已有多用户/多机器平台基础上，提供一键生成本机脚本纳管报告（script inventory +
systemd/cron runtime binding audit）并可选上报到机器 inventory API 的只读 CLI，
同时把当前控制机实际注册为机器、用现有 `data/scripts-manifest.yaml` 通过机器目标
执行只读脚本、上报盘点报告并记录证据；不复制、不重写本机脚本。

## Acceptance conditions

- AC-1: `aiops-machine-report` 可按 `--machine-id` 解析机器清单（或显式 manifest），生成合并的只读报告（inventory + runtime bindings），包含 `inventory_ok`、`runtime_ok`、`runtime_bindings`、`ok`；未显式 `--upload` 不发起网络请求；缺少配置/非法输入退出 2，报告不一致或上传失败退出 1，全部通过退出 0。
- AC-2: 机器 inventory API 接受可选的 `runtime_bindings` / `inventory_ok` / `runtime_ok` 字段，校验 schema/大小/计数并保存/返回摘要，旧的直接 inventory 上报仍兼容；非法 runtime bindings 被拒绝。
- AC-3: 当前控制机通过未入库的 `data/machines.yaml` 注册为 `lanshi-ms-7d99`（别名 `local`/`localhost`），现有脚本清单通过机器目标路由执行只读 Action（SHA-256 校验），本机报告上传并在 API/数据库读回；不读取受保护 secret 文件，不执行副作用脚本。
- AC-4: 新增正/负向测试覆盖报告生成、runtime binding 未覆盖、缺失 token/URL、上传请求断言和 API 校验；文档/任务/证据/测试同步并记录完整命令与退出码；完整 pytest、文档链接检查、Compose 配置检查与 EPE verify 记录通过，EPE 设计审批门禁未获批时如实记录。

## Scope

- Target entities: `MOD-CORE`, `MOD-INCIDENT`, `MOD-ORCHESTRATION`, `MOD-DASHBOARD`, `CONTRACT-INCIDENT-API`, `TASK-006`
- ChangeSet: `CHANGE-006`
- Write scope: `README.md`, `docs/operations.md`, `docs/plans/TASK-006-local-machine-onboarding.md`, `docs/plans/implementation/03-contracts/incident-api.md`, `src/aiops/**`, `dashboard/app.js`, `pyproject.toml`, `tests/test_machine_reporting.py`, `tests/test_multi_user_machine.py`, `engineering/epe.yaml`, `engineering/tasks/TASK-006.*`, `engineering/changesets/CHANGE-006.*`, `engineering/evidence/EVIDENCE-008.yaml`, `engineering/evidence/RUN-*/**`, `engineering/audit/events.jsonl`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`, `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`, `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline, `ADR-002` draft, `CONTRACT-INCIDENT-API` v1, `TASK-005` implemented, `AGENTS.md` current, `docs/plans/task-record.md` v2, `engineering/epe.yaml` schema-1

## Design notes (design → code)

- 报告生成器放在 `src/aiops/machine_report.py`，复用 `build_inventory` 与
  `runtime_binding`；不增加远程扫描/远程命令能力。runtime audit 从 inventory
  map（含 `manifest_scripts` 与扫描脚本）判断覆盖，报告只读。
- CLI 使用环境变量名读取 Bearer Token（默认 `AIOPS_API_TOKEN`），不接受 token
  值命令行参数，避免泄露到进程列表/log；上传目标只在 `--upload` 时请求
  `/api/v1/machines/{id}/inventory`，不打印 token。
- 现有 inventory API 的顶层 schema 允许新增可选 `runtime_bindings`、
  `inventory_ok`、`runtime_ok`；校验 runtime bindings 的 schema_version、ok、
  counts/references 结构，保存既有报告并更新摘要显示 runtime 状态。
- 本机运行配置放未入库 `data/machines.yaml`：`machine_id: lanshi-ms-7d99`、
  `transport: local`、`address: localhost`、别名 `local`/`localhost`，manifest
  指向现有 `data/scripts-manifest.yaml`；不把真实主机路径/密钥提交入库。
- 实际本机验证使用临时本地 uvicorn + 临时进程 Token 访问 `data/aiops.db`，
  生成/上传 `data/local-machine-report.json`；随后用机器目标经 Wrapper 执行
  `mihomo.stack.check`（只读）并保存输出；所有 secret 文件不读取。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `MOD-ORCHESTRATION` / 报告 CLI | `src/aiops/machine_report.py`, `src/aiops/runtime_binding.py` | `tests/test_machine_reporting.py` |
| `MOD-INCIDENT` / inventory API | `src/aiops/api.py`, `src/aiops/machines.py` | `tests/test_multi_user_machine.py` |
| `MOD-DASHBOARD` | `dashboard/app.js` | `tests/test_pack_and_dashboard.py` |
| 本机注册/上报 | untracked `data/machines.yaml` + existing manifest | local run artifacts under `data/` |
| 文档 | `README.md`, `docs/operations.md`, contract delta | docs link check |

## Baseline / reproduction

Feature baseline at 2026-12-22T11:20:00Z UTC in
`/mnt/data/Projects/Systems/03_aiops` (HEAD `181453f`, clean worktree).
Existing local manifest covers 20 Actions; policy-resolved inventory reports
17 managed, 0 unmanaged, 15 duplicate, 86 ignored, manifest 20/20 ok; runtime
binding audit reports 9 references all covered. The host is not yet registered
in `data/machines.yaml`, and no combined report/upload CLI exists. Protected
secret files were not read, printed, hashed into evidence, or committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| Full pytest suite | `.venv/bin/pytest -q -o addopts='' --disable-warnings` (cwd repo root; 2026-12-22T11:46:22Z–11:46:27Z) | passed (exit 0; 79 passed, 2 skipped) | `data/full-pytest-task006.log` |
| Focused new/affected tests | `.venv/bin/pytest -q -o addopts='' tests/test_machine_reporting.py tests/test_multi_user_machine.py tests/test_script_management.py --disable-warnings` (2026-12-22T11:46:27Z–11:46:29Z) | passed (exit 0; 17 passed) | `data/focused-task006.log` |
| Real machine scripts | `AIOPS_SCRIPT_MANIFEST=$PWD/data/scripts-manifest.yaml .venv/bin/pytest -q -o addopts='' tests/test_machine_scripts_real.py --disable-warnings` (2026-12-22T11:46:29Z–11:46:36Z) | passed (exit 0; 1 passed) | `data/machine-real-task006.log` |
| Local machine target wrapper | `printf ... '{"incident_id":"INC-2026-LOCALONB0003","action":"mihomo.upgrade","target":"lanshi-ms-7d99","params":{"check_only":true}}' \| AIOPS_MACHINE_REGISTRY=data/machines.yaml .venv/bin/python -m aiops.action_wrapper` | passed (exit 0; success, SHA-256 checked `upgrade-mihomo.sh`, `exit_code=0`) | `data/local-machine-wrapper-mihomo-upgrade-check.json` |
| Local onboarding upload + readback | local uvicorn on `data/aiops.db` + `data/machines.yaml`; `aiops.machine_report --machine-id lanshi-ms-7d99 ... --upload`; GET machine/inventory (2026-12-22T11:47:14Z–11:47:15Z) | expected exit 1 (runtime finding, expected_exit_code=1); HTTP 200 machine/inventory; machine `online`; inventory summary `inventory_ok=true`, `runtime_ok=false`, `runtime_uncovered_count=1` | `data/local-onboarding-task006.log`, `data/local-machine-report.json`, `data/local-machine-onboard-check.json`, `data/local-machine-runtime-finding.json` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . README.md SPEC.md docs/operations.md docs/plans/TASK-005-multi-user-multi-machine.md docs/plans/TASK-006-local-machine-onboarding.md docs/plans/implementation/08-decisions/ADR-002-multi-user-multi-machine.md docs/plans/implementation/08-decisions/README.md docs/plans/implementation/03-contracts/incident-api.md docs/plans/implementation/03-contracts/action-wrapper.md docs/plans/implementation/README.md migrations/README.md` | passed after final edit (exit 0; see log) | `data/docs-check-task006.log` |
| Compose config / whitespace | `POSTGRES_PASSWORD=x AIOPS_API_TOKEN=y AIOPS_CALLBACK_SECRET=z docker compose -f deploy/docker-compose.yml config`; `git diff --check` | passed (exit 0; no deployment) | recorded in this task record |
| EPE check / verify | `/home/lanshi/.local/bin/epe check --root . --task TASK-006`; `/home/lanshi/.local/bin/epe verify --root . TASK-006` | check blocked by missing draft owner approval (recorded in log); verify passed with pytest-suite RUN evidence | `data/epe-check-task006.txt`, `data/epe-verify-task006.txt`, latest `engineering/evidence/RUN-*/evidence.json` |

## Risks / open questions

- 真实三至四台远程机器仍无地址/SSH 账号/清单信息；本任务只完成控制机实际纳管和通用上报 CLI，不连接远程主机。
- runtime binding audit 与 inventory 均为只读扫描，未执行本机脚本的系统副作用；只通过 Wrapper 执行已登记只读 Action。
- 本机 runtime finding：`/etc/systemd/system/clipboard-checker.service` 的 `ExecStart=/home/$USER/bin/clipboard-checker.sh` 指向不存在路径，服务状态 `enabled`/`activating`；按边界未修改 systemd 或创建脚本，已上报为 `runtime_ok=false`（1 条 uncovered），需仓库所有者决定停用/修复该 unit。
- `ADR-002` 仍为 draft，仓库所有者批准前不能把设计状态改为 `approved`；EPE 完成审批门禁因此保持 blocked。
