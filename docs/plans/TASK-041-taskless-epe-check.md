---
schema_version: 1
id: TASK-041
type: feature
name: "Record taskless EPE check fix and project-wide gate behavior"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-041 — 记录 EPE 无 --task 全量检查修复

Owner: dsh-pi
Protocol: v2
Type: feature
Tier: T2
Tooling: repo-native (client=DeepSeek Harness dsh-pi, date=2026-12-24)
Risk: low
Design status: approved (repository owner explicit instruction in session, 2026-12-25; no EPE signature)
Implementation: implemented
Verification: passed (01_btae tests + 03_aiops full/task check + audit verify)
Evidence: unknown
Evidence refs: latest `engineering/evidence/EVIDENCE-042.yaml`
Supersedes: none
Superseded by: none

## Objective

记录 01_btae 中已提交的 EPE 全量检查修复（避免无 `--task` 时误报
`EPE-CHANGESET-MISSING` / `EPE-GATE-SCOPE` / `EPE-GATE-EVIDENCE`），并在
03_aiops 的任务、变更集、文档和证据中保存可追溯记录与验证结果。

## Acceptance conditions

- AC-1: 01_btae 提交 `56dcc3e` 修复
  `/mnt/data/Projects/Systems/01_btae/src/epe/cli.py` 与
  `/mnt/data/Projects/Systems/01_btae/src/epe/governance/gates.py`：无
  `--task` 时跳过 ChangeSet 范围校验，并按项目级最新有效 Evidence 校验必需
  检查；`--task` 范围/证据行为不变。
- AC-2: 01_btae 聚焦门禁测试 `8 passed`，全量测试 `382 passed`。
- AC-3: 03_aiops 不带 `--task` 的全量 `epe check` 退出码 0
  （`check: passed`，`architecture_ok=true`、`design_ok=true`、
  `mapping_ok=true`）；`epe check --task TASK-041` 通过；`epe audit verify`
  通过。
- AC-4: 文档链接检查通过，`epe verify TASK-041` 通过并保存脱敏证据。
- AC-5: 提交仅包含任务声明文件；不修改 03_aiops 运行时代码与主机配置。

## Scope

- Target entities: `MOD-CORE`, `TASK-041`
- ChangeSet: `CHANGE-041`
- Write scope: `docs/plans/TASK-041-taskless-epe-check.md`,
  `engineering/tasks/TASK-041.*`, `engineering/changesets/CHANGE-041.*`,
  `engineering/evidence/EVIDENCE-042.yaml`, `engineering/evidence/RUN-*/**`,
  `engineering/audit/events.jsonl`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`,
  `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`,
  `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`, `data/railway-parent.env`,
  `data/railway-owner.env`, `data/aiops-agent-worker.env`,
  `data/railway-notification-hub-vars.json`, `data/agent.env`,
  `data/docker-config/**`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline,
  `AGENTS.md` current, `docs/plans/task-record.md` v2,
  `engineering/epe.yaml` schema-1

## Design notes (design → code)

- 三条阻塞来自外部 EPE 工具而非 03_aiops 仓库文件：`cmd_check` 在未传
  `--task` 时错误进入任务 ChangeSet 范围校验分支；`finalize_gate` 在
  `task is None` 时仍要求 evidence 的 `task_id`/`changeset_id` 匹配 `None`，
  导致项目级检查永远缺少 Evidence。
- 修复保持 `--task` 行为不变：只有明确传入 `--task` 才校验任务关联 ChangeSet
  与提交范围；项目级检查跨任务匹配必需检查的最新 Evidence，并继续要求其
  `validity=valid`、`result=passed` 与正确 command/checker_version。
- 该修复已在 01_btae 仓库提交 `56dcc3e`；03_aiops 本次只记录任务/变更集/
  文档/证据，不重复复制外部源码，不修改本仓库运行时代码与主机配置。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `MOD-CORE` / governance tooling record | 01_btae commit `56dcc3e` (`cli.py`, `gates.py`, unit test) | 01_btae pytest + 03_aiops epe check |
| `TASK-041` / task record | `docs/plans/TASK-041-taskless-epe-check.md`, `engineering/tasks/TASK-041.*` | EPE verify/check |
| `CHANGE-041` | `engineering/changesets/CHANGE-041.*` | scope/check + commit |
| Evidence | `engineering/evidence/EVIDENCE-042.yaml` | docs check + audit verify |

## Baseline / reproduction

Feature baseline at 2026-12-24T05:30:00Z UTC in
`/mnt/data/Projects/Systems/03_aiops` on HEAD `24e82dd` (clean worktree).
Before the EPE fix, full `epe check` without `--task` returned exit 1 with
`EPE-CHANGESET-MISSING`, `EPE-GATE-SCOPE`, and `EPE-GATE-EVIDENCE`; after
01_btae commit `56dcc3e` it returns exit 0 (`check: passed`). No 03_aiops
runtime code or host configuration was changed; no secret contents were read
or committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| 01_btae focused gate tests | `PYTHONPATH=src .venv/bin/pytest -q -o addopts='' tests/unit/test_finalize_gate.py` (cwd `/mnt/data/Projects/Systems/01_btae`) | passed (exit 0; 8 passed) | `data/btae-focused-pytest-task041.log` |
| 01_btae full tests | `PYTHONPATH=src .venv/bin/pytest -q -o addopts=''` (cwd `/mnt/data/Projects/Systems/01_btae`) | passed (exit 0; 382 passed in 38.28s) | `data/btae-full-pytest-task041.log` |
| 01_btae commit | `git -C /mnt/data/Projects/Systems/01_btae log -1 --stat --oneline` | `56dcc3e fix(check): support project-wide check without --task` (3 files) | `data/btae-fix-commit-task041.txt` |
| Audit chain verify | `/home/lanshi/.local/bin/epe --root . audit verify` | passed (exit 0; valid true) | `data/epe-audit-verify-task041.txt` |
| Full epe check (no task) | `/home/lanshi/.local/bin/epe --root . check` | passed (exit 0; `check: passed`; architecture/design/mapping true; no three blockers) | `data/epe-check-all-task041.log` |
| TASK-041 EPE verify | `/home/lanshi/.local/bin/epe --root . verify TASK-041` | passed (exit 0; fresh valid RUN evidence) | `data/epe-verify-task041.txt` |
| TASK-041 EPE check | `/home/lanshi/.local/bin/epe --root . check --task TASK-041` | passed (exit 0) | `data/epe-check-task041.txt`, `data/epe-graph-task041.log` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . README.md SPEC.md docs/operations.md docs/plans/*.md` | passed after final edit (exit 0; see log) | `data/docs-check-task041.log` |

## Risks / open questions

- EPE 工具位于独立仓库 01_btae；本项目只记录提交 `56dcc3e` 与验证证据，
  不复制其源码。
- 无 `--task` 全量检查现按项目级最新有效 Evidence 校验必需检查；如希望按
  特定任务门禁或历史任务证据检查，仍需显式使用 `epe check --task TASK-ID`。
- 未修改 03_aiops 运行时代码与主机配置。
