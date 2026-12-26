---
schema_version: 1
id: TASK-039
type: feature
name: "Register feishu, passwords, and triage_worker modules in EPE module map"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-039 — 登记未归属模块并修复 EPE-ARCH-UNKNOWN

Owner: dsh-pi
Protocol: v2
Type: feature
Tier: T2
Tooling: repo-native (client=DeepSeek Harness dsh-pi, date=2026-12-24)
Risk: low
Design status: approved (repository owner explicit instruction in session, 2026-12-25; no EPE signature)
Implementation: implemented
Verification: passed (EPE graph/verify/check and tests)
Evidence: unknown
Evidence refs: latest `engineering/evidence/EVIDENCE-040.yaml`
Supersedes: none
Superseded by: none

## Objective

将 `src/aiops/passwords.py`、`src/aiops/feishu.py`、`src/aiops/triage_worker.py`
登记到 `engineering/epe.yaml` 的 `module_roots`，消除 `epe graph build` 的
`EPE-AST-MODULE-UNASSIGNED` 警告与 `epe check` 的 `EPE-ARCH-UNKNOWN` 架构门禁
错误。

## Acceptance conditions

- AC-1: `engineering/epe.yaml` 的 `module_roots` 将
  `src/aiops/passwords.py` 归入 `MOD-CORE`、`src/aiops/feishu.py` 归入
  `MOD-INCIDENT`、`src/aiops/triage_worker.py` 归入 `MOD-AI`（避免
  `MOD-AI -> MOD-ORCHESTRATION` 循环依赖）。
- AC-2: `epe graph build` 不再报告这三个文件的
  `EPE-AST-MODULE-UNASSIGNED` 警告或未解析静态依赖。
- AC-3: `epe check --task TASK-039` 不再出现 `EPE-ARCH-UNKNOWN` /
  `EPE-GATE-ARCH`，`architecture_ok=true` 且检查通过。
- AC-4: `epe verify TASK-039` 通过；全量 pytest 通过；文档链接检查通过。
- AC-5: 记录脱敏证据并提交，仅包含任务声明文件；不修改运行时代码与主机配置。

## Scope

- Target entities: `MOD-CORE`, `MOD-INCIDENT`, `MOD-AI`, `TASK-039`
- ChangeSet: `CHANGE-039`
- Write scope: `engineering/epe.yaml`,
  `docs/plans/TASK-039-module-map-registration.md`,
  `engineering/tasks/TASK-039.*`, `engineering/changesets/CHANGE-039.*`,
  `engineering/evidence/EVIDENCE-040.yaml`, `engineering/evidence/RUN-*/**`,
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

- `passwords.py` 是管理员登录密码哈希/校验工具，被 `identity.py` 与
  `api.py` 复用，属共享安全能力，登记到 `MOD-CORE`。
- `feishu.py` 实现飞书事件校验、Incident 创建触发与回复，是
  `api.py` 的入站事件处理组件并依赖 `IncidentService`，登记到
  `MOD-INCIDENT`；若放入 `MOD-INGEST` 会与该模块现有单向依赖不一致。
- `triage_worker.py` 是 host-side dsh-pi 自动诊断/处置/升级 worker，依赖
  `MOD-AI`、`MOD-ORCHESTRATION` Action Wrapper 与 `MOD-APPROVAL` 通知。
  若登记到 `MOD-ORCHESTRATION`，会形成 `MOD-AI -> MOD-ORCHESTRATION ->
  MOD-AI` 循环依赖（`ai/` 已依赖 Action Wrapper），EPE 架构门禁会报
  `EPE-ARCH-CYCLE`；登记到 `MOD-AI` 后依赖方向为单向，符合现有模块边界。
- 仅修改 `engineering/epe.yaml` 的 module map；运行时代码、测试与主机配置
  不做变更。修改后需重建 EPE graph 并重新运行 verify 生成最新证据。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `MOD-CORE` / password helpers | `engineering/epe.yaml` module_roots entry | `epe graph build` + `epe check` |
| `MOD-INCIDENT` / Feishu events | `engineering/epe.yaml` module_roots entry | `epe graph build` + `epe check` |
| `MOD-AI` / triage worker | `engineering/epe.yaml` module_roots entry | `epe graph build` + `epe check` |
| `TASK-039` / evidence | `engineering/evidence/EVIDENCE-040.yaml`, this record | `epe verify` + tests + docs check |

## Baseline / reproduction

Feature baseline at 2026-12-24T05:10:00Z UTC in
`/mnt/data/Projects/Systems/03_aiops` on HEAD `d22d580` (clean worktree).
Before the fix, `epe graph build` emitted `EPE-AST-MODULE-UNASSIGNED`
warnings for `feishu.py`, `passwords.py`, `triage_worker.py`, and
`epe check` blocked with `EPE-ARCH-UNKNOWN` / `EPE-GATE-ARCH`. No runtime code
or host configuration was changed; no secret contents were read or committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| EPE graph build | `/home/lanshi/.local/bin/epe --root . graph build` | passed (exit 0; no `EPE-AST-MODULE-UNASSIGNED` warnings; graph published) | `data/epe-graph-task039.log` |
| EPE verify | `/home/lanshi/.local/bin/epe verify --root . TASK-039` | passed (exit 0; fresh valid RUN evidence) | `data/epe-verify-task039.txt` |
| EPE check | `/home/lanshi/.local/bin/epe check --root . --task TASK-039` | passed (`architecture_ok=true`; no `EPE-ARCH-UNKNOWN` / `EPE-GATE-ARCH`; design/scope/test gates passed) | `data/epe-check-task039.txt` |
| Full pytest | `.venv/bin/pytest -q -o addopts='' --disable-warnings` (2026-12-24T05:12Z) | passed (exit 0; 174 passed, 3 skipped, 1 warning in 8.16s) | `data/full-pytest-task039.log` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . README.md SPEC.md docs/operations.md docs/plans/*.md` | passed after final edit (exit 0; see log) | `data/docs-check-task039.log` |

## Risks / open questions

- 模块归属基于当前依赖方向与模块职责；后续若重构 `triage_worker.py` 或
  `feishu.py` 的依赖边界，需要同步更新 `engineering/epe.yaml` 并运行
  `epe graph build` / `epe check`。
- 本次只修复 module map；既有人工审批与设计状态门禁策略保持不变。
