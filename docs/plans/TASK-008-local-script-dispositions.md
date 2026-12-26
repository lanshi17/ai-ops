---
schema_version: 1
id: TASK-008
type: Task
name: "Local script disposition completion and gated auto-clean onboarding"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-008 — 本机脚本处置收口与自动清理脚本纳管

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
Evidence refs: latest `engineering/evidence/EVIDENCE-010.yaml`
Supersedes: none
Superseded by: none

## Objective

继续把本机运维脚本纳入统一管理：将 `auto-clean.sh` 以高风险、人工审批的
固定 argv Action 登记进本机 manifest（不执行清理副作用）；把“任何显式盘点策略
处置优先于 duplicate 分类”的规则推广到所有类别，并在未入库 policy 中补齐剩余
重复副本的安全评估处置，使本机报告达到 0 unreviewed duplicate、0 unmanaged、21/21
manifest ok，同时重跑上报并确认既有 5 个 Incident 全部去重。

## Acceptance conditions

- AC-1: 盘点分类优先级为 managed > 显式 policy disposition > duplicate > unmanaged；任意显式 policy（security_blocked、duplicate_copy、out_of_scope 等）覆盖 duplicate，未匹配 policy 的副本仍为 duplicate；正负向测试通过。
- AC-2: 本机 `auto-clean.sh` 在 manifest 注册为 `host.auto_clean.apply`：固定 argv `--yes`、封闭空 schema、SHA-256、high risk、requires_human=true、auto_execute=false、deduplicate=true、timeout 600；错误参数 exit 2、生产脚本禁用 exit 4，未执行脚本副作用。
- AC-3: 未入库 policy 完成剩余重复副本处置（duplicate_copy/deployment_repo_variant/out_of_scope 等），本机报告为 managed 18、duplicate 0、unmanaged 0、ignored 100、manifest 21/21 ok、unreadable 1；上传后机器摘要更新，5 个既有 script-audit Incident 两次重跑均为 created 0/deduplicated 5；不读取 secret 文件、不修改 systemd/脚本。
- AC-4: 文档、测试、任务记录、证据、EVIDENCE-010 与完整 pytest/文档/Compose/EPE verify 记录同步；EPE 审批门禁未获批时如实记录。

## Scope

- Target entities: `MOD-ORCHESTRATION`, `MOD-INCIDENT`, `CONTRACT-INCIDENT-API`, `TASK-008`
- ChangeSet: `CHANGE-008`
- Write scope: `README.md`, `docs/operations.md`, `docs/plans/TASK-008-local-script-dispositions.md`, `docs/plans/implementation/03-contracts/incident-api.md`, `src/aiops/script_inventory.py`, `tests/test_script_management.py`, `engineering/tasks/TASK-008.*`, `engineering/changesets/CHANGE-008.*`, `engineering/evidence/EVIDENCE-010.yaml`, `engineering/evidence/RUN-*/**`, `engineering/audit/events.jsonl`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`, `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`, `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline, `CONTRACT-INCIDENT-API` v1, `TASK-007` implemented, `AGENTS.md` current, `docs/plans/task-record.md` v2, `engineering/epe.yaml` schema-1

## Design notes (design → code)

- 简化 `build_inventory` 分类优先级：managed 后先匹配 policy，命中即按
  category/reason 输出 `ignored`；未命中才看 duplicate digest 组；最后
  unmanaged。显式 policy 是已评估处置，duplicate 仅作为未评审副本的兜底。
- 本机未入库 manifest 增加 `host.auto_clean.apply`：脚本保持原位与原文，
  SHA-256 固定，argv `--yes`（非交互清理，属于高风险副作用，只能经人工审批
  执行）；测试只验证注册元数据、错误参数与 `AIOPS_PROD_SCRIPTS_ENABLED=false`
  禁用路径，不执行清理。
- 未入库 policy 根据只读脚本头/参数/危险能力评估补充处置：`auto-clean.sh`
  目标路径由 manifest 管理，旧副本、重复的 mihomo 栈/网络副本、依赖/代理/root
  通道/桥接 helper 分别以 `duplicate_copy`/`deployment_repo_variant`/
  `out_of_scope` 明确记录理由；不改原脚本。
- 真实本机验证继续使用临时本地 API + `data/aiops.db`，只上传报告并同步
  Incident；重复执行验证去重与摘要更新；所有密钥仍只通过环境变量传递。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `MOD-ORCHESTRATION` / policy precedence | `src/aiops/script_inventory.py` | `tests/test_script_management.py` |
| 本机 manifest/action | untracked `data/scripts-manifest.yaml` | Wrapper registration/disabled/bad-param artifacts |
| 本机 policy dispositions | untracked `data/scripts-inventory-policy.yaml` | local report counts + upload state |
| `MOD-INCIDENT` / dedup loop | `aiops.machine_report` existing `--upload --emit-incidents` | local onboarding task008 artifacts |
| 文档 | `README.md`, `docs/operations.md`, contract delta | docs link check |

## Baseline / reproduction

Feature baseline at 2026-12-22T12:05:00Z UTC in
`/mnt/data/Projects/Systems/03_aiops` on HEAD `f45154c` (clean worktree).
Local report before this task: managed 17, duplicate 13, ignored 88, manifest
20/20 ok, 5 existing script-audit Incidents; remaining duplicate copies lacked
explicit dispositions and `auto-clean.sh` was not registered as an Action.
Protected secret files were not read, printed, hashed into evidence, or
committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| Full pytest suite | `.venv/bin/pytest -q -o addopts='' --disable-warnings` (cwd repo root; 2026-12-22T12:06:23Z–12:06:28Z) | passed (exit 0; 83 passed, 2 skipped) | `data/full-pytest-task008.log` |
| Focused tests | `.venv/bin/pytest -q -o addopts='' tests/test_script_management.py tests/test_machine_reporting.py tests/test_multi_user_machine.py --disable-warnings` (2026-12-22T12:06:28Z–12:06:30Z) | passed (exit 0; 21 passed) | `data/focused-task008.log` |
| Real machine scripts | `AIOPS_SCRIPT_MANIFEST=$PWD/data/scripts-manifest.yaml .venv/bin/pytest -q -o addopts='' tests/test_machine_scripts_real.py --disable-warnings` (2026-12-22T12:06:30Z–12:06:36Z) | passed (exit 0; 1 passed) | `data/machine-real-task008.log` |
| Gated auto-clean registration/negative controls | `--list-actions`; execute `host.auto_clean.apply` with `AIOPS_PROD_SCRIPTS_ENABLED=false`; execute with invalid `unexpected` param | passed (exit 0 listing; disabled exit 4 `FORBIDDEN_ACTION`; bad param exit 2 `VALIDATION_ERROR`; no script execution) | `data/local-machine-actions.json`, `data/real-cli-host-auto-clean-disabled.json`, `data/real-cli-host-auto-clean-badparam.json` |
| Local onboarding + dedup loop | local uvicorn on `data/aiops.db` + `data/machines.yaml`; `aiops.machine_report --machine-id lanshi-ms-7d99 ... --upload --emit-incidents` twice (2026-12-22T12:07:00Z–12:07:01Z) | expected exit 1 both runs (runtime finding expected_exit_code=1); uploaded; incidents created=0/dedup=5 twice; machine online; counts managed=18, duplicate=0, unmanaged=0, ignored=100, manifest_ok=21, unreadable=1 | `data/local-onboarding-task008.log`, `data/local-machine-emit-task008-run1.json`, `data/local-machine-emit-task008-run2.json`, `data/local-machine-onboard-task008-state.json`, `data/local-machine-report.json` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . README.md SPEC.md docs/operations.md docs/plans/TASK-005-multi-user-multi-machine.md docs/plans/TASK-006-local-machine-onboarding.md docs/plans/TASK-007-script-audit-incidents.md docs/plans/TASK-008-local-script-dispositions.md docs/plans/implementation/08-decisions/ADR-002-multi-user-multi-machine.md docs/plans/implementation/08-decisions/README.md docs/plans/implementation/03-contracts/incident-api.md docs/plans/implementation/03-contracts/action-wrapper.md docs/plans/implementation/README.md migrations/README.md` | passed after final edit (exit 0; see log) | `data/docs-check-task008.log` |
| Compose config / whitespace | `POSTGRES_PASSWORD=x AIOPS_API_TOKEN=y AIOPS_CALLBACK_SECRET=z docker compose -f deploy/docker-compose.yml config`; `git diff --check` | passed (exit 0; no deployment) | recorded in this task record |
| EPE check / verify | `/home/lanshi/.local/bin/epe check --root . --task TASK-008`; `/home/lanshi/.local/bin/epe verify --root . TASK-008` | check blocked only by draft design owner approval (log); verify passed with pytest-suite RUN evidence | `data/epe-check-task008.txt`, `data/epe-verify-task008.txt`, latest `engineering/evidence/RUN-*/evidence.json` |

## Risks / open questions

- `host.auto_clean.apply` 为高风险清理 Action，本任务只完成注册与禁用/参数负向验证，未执行任何清理；实际运行仍需人工审批和明确授权。
- `duplicate_groups` 仍报告 9 个内容相同组（包含 managed 与已处置副本）作为原始重复检测信息；`duplicate` 分类为本任务后的 `0`，两者语义不同。
- `/usr/local/bin/send_sms.py` 对当前用户不可读（unreadable 1），未读取/修改；如需纳入需 root 权限与所有者授权。
- 既有 5 个 script-audit Incident 与 runtime finding 仍待仓库所有者按审批流程处置。
