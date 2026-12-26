---
schema_version: 1
id: TASK-012
type: Task
name: "Unreadable policy dispositions and duplicate-group review metadata"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-012 — 不可读脚本策略处置与重复组评审元数据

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
Evidence refs: latest `engineering/evidence/EVIDENCE-014.yaml`
Supersedes: none
Superseded by: none

## Objective

收口本机盘点剩余的可解释性缺口：对不可读候选应用显式 policy 处置并保留原因
（`/usr/local/bin/send_sms.py` → `root_owned_dependency`）；为重复内容组增加
managed/dispositioned/unreviewed 路径与 unreviewed 组计数，区分原始重复内容与
未评审副本；通过 `/scripts` API 与 Dashboard 展示 unreadable/duplicate groups，
使本机 118 脚本、9 个原始重复组和 1 个不可读依赖都有明确、可审计的状态。

## Acceptance conditions

- AC-1: `build_inventory` 对不可读候选匹配 policy 时保留 `unreadable` 条目并附加 `policy_category`/`policy_reason`，输出 `unreadable_policy_categories`；重复组输出 `managed_paths`/`dispositioned_paths`/`unreviewed_paths`，counts 增加 `unreviewed_duplicate_groups`；已评审副本不计 duplicate/unreviewed，未评审副本仍为 duplicate；正负向测试覆盖。
- AC-2: inventory API 允许并校验 `unreadable_policy_categories` 与受限 unreadable 字段（path/error/policy_category/policy_reason），拒绝额外字段；摘要包含 `unreadable_count`/`unreadable_policy_categories`；`/scripts` 返回 `unreadable`/`unreadable_policy_categories`/`duplicate_groups`；旧报告兼容。
- AC-3: Dashboard 机器详情展示“不可读文件与重复组”JSON 备注，机器列表摘要显示 unreadable 数量；静态/Node 测试通过且无 innerHTML。
- AC-4: 未入库 policy 为 `/usr/local/bin/send_sms.py` 添加 `root_owned_dependency` 处置；本机报告/上传结果 counts=scanned 118/managed 18/duplicate 0/unmanaged 0/ignored 100/unreadable 1/manifest_ok 21、duplicate_groups 9/unreviewed_duplicate_groups 0；两轮 `--upload --emit-incidents` 保持 5 个既有 Incident 去重；不读取/修改受保护文件与脚本。
- AC-5: 文档/任务/证据/完整 pytest/文档检查/Compose/EPE verify 同步并提交；EPE 审批缺失如实记录。

## Scope

- Target entities: `MOD-ORCHESTRATION`, `MOD-INCIDENT`, `MOD-DASHBOARD`, `TASK-012`
- ChangeSet: `CHANGE-012`
- Write scope: `README.md`, `docs/operations.md`, `docs/plans/TASK-012-unreadable-duplicate-dispositions.md`, `docs/plans/implementation/03-contracts/incident-api.md`, `src/aiops/script_inventory.py`, `src/aiops/machines.py`, `dashboard/index.html`, `dashboard/app.js`, `tests/test_script_management.py`, `tests/test_multi_user_machine.py`, `tests/test_pack_and_dashboard.py`, `engineering/tasks/TASK-012.*`, `engineering/changesets/CHANGE-012.*`, `engineering/evidence/EVIDENCE-014.yaml`, `engineering/evidence/RUN-*/**`, `engineering/audit/events.jsonl`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`, `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`, `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline, `CONTRACT-INCIDENT-API` v1, `TASK-011` implemented, `AGENTS.md` current, `docs/plans/task-record.md` v2, `engineering/epe.yaml` schema-1

## Design notes (design → code)

- 不可读候选在读取 hash 失败时先匹配 policy；命中则仍记在 `unreadable`
  列表但附加 category/reason，不伪造 hash/内容校验；`unreadable_policy_categories`
  汇总处置类别，仍保留 `counts.unreadable`。
- 重复组在分类之后构建，保留原始 `paths` 与哈希，新增
  `managed_paths`、`dispositioned_paths`（含 status/policy_category）与
  `unreviewed_paths`；`counts.duplicate_groups` 保留原始组数，
  `counts.unreviewed_duplicate_groups` 只统计仍有 duplicate 的组。
- API 严格白名单校验 unreadable 条目与新计数映射；`/scripts` 返回
  unreadable/duplicate_groups；Dashboard 详情新增 notes pre 区块。
- 未入库 policy 添加 root-owned send_sms 处置；真实本地 API 重跑报告、
  上传并验证 5 个 Incident 去重，不修改脚本或系统文件。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `MOD-ORCHESTRATION` / inventory | `src/aiops/script_inventory.py` | `tests/test_script_management.py` |
| `MOD-INCIDENT` / API | `src/aiops/machines.py` | `tests/test_multi_user_machine.py` |
| `MOD-DASHBOARD` | `dashboard/index.html`, `dashboard/app.js` | `tests/test_pack_and_dashboard.py` |
| 本机 policy/report | untracked policy + local API artifacts | `data/local-onboarding-task012.log` |
| 文档 | `README.md`, `docs/operations.md`, contract delta | docs link check |

## Baseline / reproduction

Feature baseline at 2026-12-22T12:40:00Z UTC in
`/mnt/data/Projects/Systems/03_aiops` on HEAD `6bb0c22` (clean worktree).
Local report has `unreadable=1` without policy category and raw
`duplicate_groups=9` without per-path disposition details; `/scripts` does not
return either list. Protected secret files were not read, printed, hashed into
evidence, or committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| Full pytest suite | `.venv/bin/pytest -q -o addopts='' --disable-warnings` (cwd repo root; 2026-12-22T12:45:15Z–12:45:20Z) | passed (exit 0; 89 passed, 2 skipped) | `data/full-pytest-task012.log` |
| Focused tests | `.venv/bin/pytest -q -o addopts='' tests/test_script_management.py tests/test_multi_user_machine.py tests/test_pack_and_dashboard.py tests/test_machine_reporting.py tests/test_secret_scan.py --disable-warnings` (2026-12-22T12:45:20Z–12:45:23Z) | passed (exit 0; 33 passed) | `data/focused-task012.log` |
| Real machine scripts | `AIOPS_SCRIPT_MANIFEST=$PWD/data/scripts-manifest.yaml .venv/bin/pytest -q -o addopts='' tests/test_machine_scripts_real.py --disable-warnings` (2026-12-22T12:45:23Z–12:45:29Z) | passed (exit 0; 1 passed) | `data/machine-real-task012.log` |
| Local onboarding + dispositions + dedup | local uvicorn on `data/aiops.db`; `aiops.machine_report --secret-scan --upload --emit-incidents` twice (2026-12-22T12:43:31Z–12:43:33Z) | expected exit 1 both runs; uploaded; counts scanned=118 managed=18 duplicate=0 unmanaged=0 ignored=100 unreadable=1 manifest_ok=21; duplicate_groups=9/unreviewed_duplicate_groups=0; unreadable_policy_categories={root_owned_dependency:1}; 5 existing Incidents created=0/dedup=5 twice | `data/local-onboarding-task012.log`, `data/local-machine-emit-task012-run1.json`, `data/local-machine-emit-task012-run2.json`, `data/local-machine-onboard-task012-state.json`, `data/local-machine-report.json` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . README.md SPEC.md docs/operations.md docs/plans/TASK-005-multi-user-multi-machine.md docs/plans/TASK-006-local-machine-onboarding.md docs/plans/TASK-007-script-audit-incidents.md docs/plans/TASK-008-local-script-dispositions.md docs/plans/TASK-009-machine-script-catalog.md docs/plans/TASK-010-masked-secret-scan.md docs/plans/TASK-011-incident-dashboard-disposition.md docs/plans/TASK-012-unreadable-duplicate-dispositions.md docs/plans/implementation/08-decisions/ADR-002-multi-user-multi-machine.md docs/plans/implementation/08-decisions/README.md docs/plans/implementation/03-contracts/incident-api.md docs/plans/implementation/03-contracts/action-wrapper.md docs/plans/implementation/README.md migrations/README.md` | passed after final edit (exit 0; see log) | `data/docs-check-task012.log` |
| Compose config / whitespace | `POSTGRES_PASSWORD=x AIOPS_API_TOKEN=y AIOPS_CALLBACK_SECRET=z docker compose -f deploy/docker-compose.yml config`; `git diff --check` | passed (exit 0; no deployment) | recorded in this task record |
| EPE check / verify | `/home/lanshi/.local/bin/epe check --root . --task TASK-012`; `/home/lanshi/.local/bin/epe verify --root . TASK-012` | check blocked only by draft design owner approval (log); verify passed with pytest-suite RUN evidence | `data/epe-check-task012.txt`, `data/epe-verify-task012.txt`, latest `engineering/evidence/RUN-*/evidence.json` |

## Risks / open questions

- 不可读文件未被读取或哈希校验；`root_owned_dependency` 仅记录经评审的依赖归属，若未来需要完整性校验仍需 root/owner 授权。
- raw `duplicate_groups=9` 仍保留内容相同信息，但所有路径均为 managed/已处置，未评审副本为 0；后续新增副本仍会被 `duplicate`/`unreviewed_duplicate_groups` 捕获。
