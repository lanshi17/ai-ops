---
schema_version: 1
id: TASK-022
type: Task
name: "Manifest-declared inventory scan roots"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-022 — 机器清单声明默认盘点根目录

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
Evidence refs: latest `engineering/evidence/EVIDENCE-024.yaml`
Supersedes: none
Superseded by: none

## Objective

让本机清单承担机器级的盘点配置：`data/scripts-manifest.yaml` 可声明顶层
`roots` 列表，`aiops-machine-report` 与 `aiops-scripts` 在未显式给出 `--root`
且未设置 `AIOPS_SCRIPT_ROOTS` 时自动采用清单中的根目录（支持 `${ENV}`/`~`
展开、相对清单目录解析、去重、上限 256）。这样计划任务只需通过机器注册表
或 `--manifest` 引用清单即可持续盘点当前 15 个根目录，不必在命令行/环境变量
重复维护一长串路径；显式 `--root` 与环境变量仍保持最高优先级。

## Acceptance conditions

- AC-1: `script_manifest` 新增 `load_script_manifest_roots`；清单顶层 `roots` 可选，缺省返回空列表；必须是字符串列表且每项非空，展开 `${ENV}`/`~` 并相对清单文件目录解析，去重保序，最多 256 项；非法返回 `ScriptManifestError`。既有 `load_script_manifest` 忽略顶层 `roots` 且脚本 Action 解析兼容。
- AC-2: `build_machine_report` 在 `roots` 为空时从已解析 manifest（`--manifest` 或机器注册表 `manifest_path`）读取默认 roots；仍为空则抛 `MachineReportError`（含 `at least one root`）。`aiops-machine-report` 与 `aiops-scripts` 优先级：`--root` > `AIOPS_SCRIPT_ROOTS` > 清单 `roots`；无任何 roots 返回 exit 2；无效清单 roots 返回 exit 2 且错误消息可见。
- AC-3: 未入库本机 `data/scripts-manifest.yaml` 增加当前 15 个扫描 roots；真实 `aiops-scripts --manifest ...` 与 `aiops-machine-report --machine-registry ...` 均无需 `--root`，盘点计数保持 scanned=120/managed=18/ignored=102/unreadable=1/manifest_ok=21、Action 目录 21、脱敏发现 4、runtime 未覆盖 1；如执行上传仍去重既有 5 个 Incident，主机脚本/受保护文件不修改/读取。
- AC-4: `deploy/scripts.manifest.example.yaml`、README、操作文档补充 `roots` 语义与优先级；单元测试覆盖解析/校验/去重/环境占位符/优先级/清单与注册表回退/错误路径。
- AC-5: 全量 pytest、本机真实脚本测试、文档链接检查、Compose 配置、临时 PostgreSQL 幂等迁移、`epe verify`/任务/证据记录并提交；审批缺失如实记录。

## Scope

- Target entities: `MOD-ORCHESTRATION`, `MOD-INCIDENT`, `TASK-022`
- ChangeSet: `CHANGE-022`
- Write scope: `README.md`, `docs/operations.md`, `docs/plans/TASK-022-manifest-scan-roots.md`, `deploy/scripts.manifest.example.yaml`, `src/aiops/action_wrapper/script_manifest.py`, `src/aiops/script_inventory.py`, `src/aiops/machine_report.py`, `tests/test_manifest_roots.py`, `engineering/tasks/TASK-022.*`, `engineering/changesets/CHANGE-022.*`, `engineering/evidence/EVIDENCE-024.yaml`, `engineering/evidence/RUN-*/**`, `engineering/audit/events.jsonl`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`, `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`, `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline, `AGENTS.md` current, `docs/plans/task-record.md` v2, `engineering/epe.yaml` schema-1, `TASK-021` implemented

## Design notes (design → code)

- 抽出 `_load_manifest_document` 复用 YAML/根/schema_version 校验；
  `load_script_manifest_roots` 返回展开后的绝对路径列表，不改变现有
  `load_script_manifest` 返回类型，Action Wrapper 无需感知 roots。
- `build_machine_report` 解析 manifest 后回退到清单 roots；`machine_report.main`
  不再提前拒绝空 roots，使注册表解析出的 manifest roots 能生效。
- `script_inventory.main` 在 CLI/环境 roots 为空时读取 `--manifest` 的 roots；
  错误仍按原有 exit 2 返回，消息保留 `--root` 关键字兼容。
- 本机未入库清单添加根目录列表；`--root`/`AIOPS_SCRIPT_ROOTS` 优先级不变，
  允许临时覆盖或追加根目录。
- 示例清单加入 `${HOME}/scripts` 等占位符示例，提醒路径在部署主机展开而非提交
  真实主机路径。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `MOD-ORCHESTRATION` / manifest roots | `src/aiops/action_wrapper/script_manifest.py` | `tests/test_manifest_roots.py` |
| `MOD-ORCHESTRATION` / CLI precedence | `src/aiops/machine_report.py`, `src/aiops/script_inventory.py` | `tests/test_manifest_roots.py`, `tests/test_machine_reporting.py` |
| 本机清单配置 | untracked `data/scripts-manifest.yaml` + local real run | `data/local-roots-task022.log`, `data/local-machine-report-task022.json` |
| 模板/文档 | `deploy/scripts.manifest.example.yaml`, `README.md`, `docs/operations.md` | docs link check |

## Baseline / reproduction

Feature baseline at 2026-12-22T14:45:00Z UTC in
`/mnt/data/Projects/Systems/03_aiops` on HEAD `cb28d98` (clean worktree).
The local manifest contains 21 Actions but no inventory roots; every
`aiops-machine-report`/`aiops-scripts` invocation must repeat 15 `--root`
arguments or set `AIOPS_SCRIPT_ROOTS`. Protected secret files were not read,
printed, hashed into evidence, or committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| Full pytest suite | `.venv/bin/pytest -q -o addopts='' --disable-warnings` (cwd repo root; 2026-12-22T14:45:06Z–14:45:13Z) | passed (exit 0; 109 passed, 3 skipped) | `data/full-pytest-task022.log` |
| Focused roots/report/inventory/scan tests | `.venv/bin/pytest -q -o addopts='' tests/test_manifest_roots.py tests/test_machine_reporting.py tests/test_script_management.py tests/test_secret_scan.py --disable-warnings` (2026-12-22T14:45:13Z–14:45:14Z) | passed (exit 0; 24 passed) | `data/focused-task022.log` |
| Real machine scripts | `AIOPS_SCRIPT_MANIFEST=$PWD/data/scripts-manifest.yaml .venv/bin/pytest -q -o addopts='' tests/test_machine_scripts_real.py --disable-warnings` (2026-12-22T14:45:14Z–14:45:20Z) | passed (exit 0; 1 passed) | `data/machine-real-task022.log` |
| Ephemeral PostgreSQL migrations/API | docker `postgres:16-alpine`; both URL forms `Applied 4 migration file(s)` exit 0; migration/API integration passed (2026-12-22T14:45:23Z–14:45:24Z) | passed (exit 0) | `data/postgres-task022.log` |
| Local manifest-roots run (no `--root`) | `.venv/bin/python -m aiops.script_inventory --manifest data/scripts-manifest.yaml --policy data/scripts-inventory-policy.yaml --output data/local-inventory-task022.json`; local API + `.venv/bin/python -m aiops.machine_report --machine-id lanshi-ms-7d99 --machine-registry data/machines.yaml --policy data/scripts-inventory-policy.yaml --output data/local-machine-report-task022.json --secret-scan --upload --emit-incidents --api-url http://127.0.0.1:18089 --api-token-env AIOPS_API_TOKEN` without `--root` or `AIOPS_SCRIPT_ROOTS` (2026-12-22T14:44:53Z–14:44:54Z) | inventory exit 0; report expected exit 1 (runtime gap) uploaded; both reports 15 manifest roots exactly, counts scanned=120 managed=18 ignored=102 unreadable=1 manifest_ok=21, catalog 21, secret findings 4, runtime uncovered 1; upload snapshot_id=5, changed=false; 5 script-audit Incidents created=0/deduplicated=5; no token in output | `data/local-roots-task022.log`, `data/local-roots-task022.json`, `data/local-inventory-task022.json`, `data/local-machine-report-task022.json`, `data/local-machine-emit-task022.json` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . README.md SPEC.md docs/operations.md docs/plans/TASK-005-multi-user-multi-machine.md docs/plans/TASK-006-local-machine-onboarding.md docs/plans/TASK-007-script-audit-incidents.md docs/plans/TASK-008-local-script-dispositions.md docs/plans/TASK-009-machine-script-catalog.md docs/plans/TASK-010-masked-secret-scan.md docs/plans/TASK-011-incident-dashboard-disposition.md docs/plans/TASK-012-unreadable-duplicate-dispositions.md docs/plans/TASK-013-dashboard-browser-e2e.md docs/plans/TASK-014-machine-heartbeat.md docs/plans/TASK-015-machine-scoped-users.md docs/plans/TASK-016-railway-docker-lab-lanshi-dev.md docs/plans/TASK-017-dashboard-user-admin.md docs/plans/TASK-018-action-catalog-upload.md docs/plans/TASK-019-machine-inventory-history.md docs/plans/TASK-020-inventory-snapshots-diff.md docs/plans/TASK-021-inventory-diff-metadata.md docs/plans/TASK-022-manifest-scan-roots.md docs/plans/implementation/08-decisions/ADR-002-multi-user-multi-machine.md docs/plans/implementation/08-decisions/README.md docs/plans/implementation/03-contracts/incident-api.md docs/plans/implementation/03-contracts/action-wrapper.md docs/plans/implementation/README.md migrations/README.md` | passed after final edit (exit 0; see log) | `data/docs-check-task022.log` |
| Compose config / whitespace | `POSTGRES_PASSWORD=x AIOPS_API_TOKEN=y AIOPS_CALLBACK_SECRET=z docker compose -f deploy/docker-compose.yml config`; `git diff --check` | passed (exit 0; no deployment) | recorded in this task record |
| EPE check / verify | `/home/lanshi/.local/bin/epe check --root . --task TASK-022`; `/home/lanshi/.local/bin/epe verify --root . TASK-022` | check blocked only by draft design owner approval (log); verify passed with pytest-suite RUN evidence | `data/epe-check-task022.txt`, `data/epe-verify-task022.txt`, latest `engineering/evidence/RUN-*/evidence.json` |

## Risks / open questions

- 清单 roots 仅影响只读扫描范围，不会执行脚本或修改主机；错误配置会导致扫描遗漏，需通过盘点报告 `roots` 字段核对。
- 清单 roots 可与 `--root` 追加混用；显式参数优先，若需同时使用应通过 `AIOPS_SCRIPT_ROOTS` 或写入清单。
- 真实 Railway 部署、`lanshi-dev`/`lab` 远程地址与密钥仍待仓库所有者提供，本轮未执行远程连接。
