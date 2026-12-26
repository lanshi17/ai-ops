---
schema_version: 1
id: TASK-007
type: Task
name: "Script audit incident loop and security policy precedence"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-007 — 脚本审计 Incident 闭环与安全策略优先级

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
Evidence refs: latest `engineering/evidence/EVIDENCE-009.yaml`
Supersedes: none
Superseded by: none

## Objective

把机器脚本报告中的可执行发现接入统一 Incident 生命周期：`aiops-machine-report
--upload --emit-incidents` 为 runtime 未覆盖引用、manifest 完整性失败以及
`security_blocked` / `runtime_drift` 策略项创建/去重 Incident；同时让
`security_blocked` 策略优先于重复副本分类，避免含硬编码凭据的副本只显示为普通
duplicate。所有动作只读/平台内写入，不改本机脚本或 systemd。

## Acceptance conditions

- AC-1: 盘点策略中 `security_blocked` 规则优先于 duplicate 分类：匹配该策略的重复副本输出为 `ignored` + `policy_category=security_blocked`/reason；其他 duplicate 保持原分类；managed 优先级不变；正负向测试覆盖。
- AC-2: 机器报告可转换为稳定 Incident 请求（runtime uncovered、manifest drift/missing/unreadable、policy security_blocked/runtime_drift），fingerprint 稳定可去重，alert 字段不含密钥值；纯函数正负向测试覆盖。
- AC-3: `--emit-incidents` 必须与 `--upload` 联用；通过 Bearer 环境变量 Token 调用 Incident API（不打印 Token）；返回创建/去重数量；HTTP/参数错误有明确退出码与错误输出；上传失败不继续发 Incident；单元测试使用 MockTransport/替身验证请求断言。
- AC-4: 真实本机流程：更新未入库 policy 将已知含密钥副本标记 security_blocked；重新生成/上传报告并把本地发现写入 `data/aiops.db` Incident API，读回 Incident 列表/详情与机器摘要；仍不读取受保护 secret 文件、不修改 systemd/脚本。
- AC-5: 文档、任务记录、证据、EVIDENCE-009 与完整 pytest/文档检查/Compose/EPE verify 同步；EPE check 缺 owner 审批时如实记录。

## Scope

- Target entities: `MOD-ORCHESTRATION`, `MOD-INCIDENT`, `MOD-DASHBOARD`, `CONTRACT-INCIDENT-API`, `TASK-007`
- ChangeSet: `CHANGE-007`
- Write scope: `README.md`, `docs/operations.md`, `docs/plans/TASK-007-script-audit-incidents.md`, `docs/plans/implementation/03-contracts/incident-api.md`, `src/aiops/script_inventory.py`, `src/aiops/machine_report.py`, `tests/test_script_management.py`, `tests/test_machine_reporting.py`, `engineering/tasks/TASK-007.*`, `engineering/changesets/CHANGE-007.*`, `engineering/evidence/EVIDENCE-009.yaml`, `engineering/evidence/RUN-*/**`, `engineering/audit/events.jsonl`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`, `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`, `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline, `CONTRACT-INCIDENT-API` v1, `TASK-006` implemented, `AGENTS.md` current, `docs/plans/task-record.md` v2, `engineering/epe.yaml` schema-1

## Design notes (design → code)

- `script_inventory.build_inventory` 对非 managed 脚本先匹配 policy；若命中
  `security_blocked` 则直接归类为 ignored/security_blocked，再判断 duplicate；
  其他 policy 分类仍在 duplicate 之后，保持“重复副本需人工 canonical 复核”的
  既有语义。managed 仍优先。
- `machine_report` 新增纯函数 `build_audit_incidents(report)` 与
  `emit_machine_incidents(...)`：每个问题生成
  `source=script-audit`、`service=script-management`、`target/machine_id=机器ID`、
  `fingerprint=script-audit-<sha256(issue_key)[:32]>` 的 IncidentCreate payload；
  runtime uncovered 为 medium，manifest 异常与 security_blocked 为 high，
  runtime_drift 为 medium。alert 只含类别/路径/unit/分类/report 时间等非敏感元数据。
- CLI `--emit-incidents` 要求 `--upload`；先上传机器报告，成功后按顺序 POST
  `/api/v1/incidents`，汇总 created/deduplicated；失败返回 1 并输出不含 Token 的
  错误 JSON。API Token 仍只从环境变量名读取。
- 本机未入库 policy 补充已知含硬编码凭据副本路径；真实本机重跑报告（不改脚本/
  systemd），上传并创建本地 Incident，保存结果 artifact 供复核。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `MOD-ORCHESTRATION` / policy | `src/aiops/script_inventory.py` | `tests/test_script_management.py` |
| `MOD-ORCHESTRATION` / incident sync | `src/aiops/machine_report.py` | `tests/test_machine_reporting.py` |
| `MOD-INCIDENT` / API loop | Incident API `/api/v1/incidents` | local onboarding + readback |
| `MOD-DASHBOARD` | `dashboard/` existing incident center displays created incidents | local state readback |
| 文档 | `README.md`, `docs/operations.md`, contract delta | docs link check |

## Baseline / reproduction

Feature baseline at 2026-12-22T11:50:00Z UTC in
`/mnt/data/Projects/Systems/03_aiops` on HEAD `ad587b7` (clean worktree).
Local report has 1 runtime uncovered missing path and 3 security-blocked copies
where duplicate classification previously masked policy on two copies; no
script-audit Incidents are emitted into `data/aiops.db`. Protected secret files
were not read, printed, hashed into evidence, or committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| Full pytest suite | `.venv/bin/pytest -q -o addopts='' --disable-warnings` (cwd repo root; 2026-12-22T11:59:35Z–11:59:40Z) | passed (exit 0; 83 passed, 2 skipped) | `data/full-pytest-task007.log` |
| Focused tests | `.venv/bin/pytest -q -o addopts='' tests/test_machine_reporting.py tests/test_script_management.py tests/test_multi_user_machine.py --disable-warnings` (2026-12-22T11:59:40Z–11:59:42Z) | passed (exit 0; 21 passed) | `data/focused-task007.log` |
| Real machine scripts | `AIOPS_SCRIPT_MANIFEST=$PWD/data/scripts-manifest.yaml .venv/bin/pytest -q -o addopts='' tests/test_machine_scripts_real.py --disable-warnings` (2026-12-22T11:59:42Z–11:59:48Z) | passed (exit 0; 1 passed) | `data/machine-real-task007.log` |
| Local onboarding + incident emit loop | local uvicorn on `data/aiops.db`, `data/machines.yaml`; `aiops.machine_report --machine-id lanshi-ms-7d99 ... --upload --emit-incidents` run twice (2026-12-22T11:58:14Z–11:58:15Z) | expected exit 1 both runs (report has 1 runtime uncovered, expected_exit_code=1); run1 incidents created=5/dedup=0, run2 created=0/dedup=5; machine online, inventory ok, runtime_ok=false/uncovered=1; GET incidents returns 5 script-audit Incidents | `data/local-onboarding-task007.log`, `data/local-machine-emit-run1.json`, `data/local-machine-emit-run2.json`, `data/local-machine-onboard-task007-state.json`, `data/local-machine-report.json` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . README.md SPEC.md docs/operations.md docs/plans/TASK-005-multi-user-multi-machine.md docs/plans/TASK-006-local-machine-onboarding.md docs/plans/TASK-007-script-audit-incidents.md docs/plans/implementation/08-decisions/ADR-002-multi-user-multi-machine.md docs/plans/implementation/08-decisions/README.md docs/plans/implementation/03-contracts/incident-api.md docs/plans/implementation/03-contracts/action-wrapper.md docs/plans/implementation/README.md migrations/README.md` | passed after final edit (exit 0; see log) | `data/docs-check-task007.log` |
| Compose config / whitespace | `POSTGRES_PASSWORD=x AIOPS_API_TOKEN=y AIOPS_CALLBACK_SECRET=z docker compose -f deploy/docker-compose.yml config`; `git diff --check` | passed (exit 0; no deployment) | recorded in this task record |
| EPE check / verify | `/home/lanshi/.local/bin/epe check --root . --task TASK-007`; `/home/lanshi/.local/bin/epe verify --root . TASK-007` | check blocked only by draft design owner approval (log); verify passed with pytest-suite RUN evidence | `data/epe-check-task007.txt`, `data/epe-verify-task007.txt`, latest `engineering/evidence/RUN-*/evidence.json` |

## Risks / open questions

- 自动创建的 Incident 仅表示审计发现，不自动修复主机；仍需人工审批/处置。
- 真实远程机器未配置；本任务只在本机上报并验证 Incident 闭环。
- 本机新增 5 个 script-audit Incident：3 个 `security_blocked`（2 个 proxy-panel 变体 + update_ddns，高）、1 个 `runtime_drift`（atrust route guard，中）、1 个 runtime 未覆盖引用（clipboard-checker missing path，中）；均未执行主机修复。
