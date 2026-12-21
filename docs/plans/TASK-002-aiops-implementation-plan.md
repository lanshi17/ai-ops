# TASK-002 — 统一 AIOps 平台落地方案文档目录

Owner: codex
Protocol: v2
Type: feature
Tier: T2
Tooling: mcp (client=Codex CLI 0.179.0, date=2026-12-21)
Risk: medium
Design status: draft (approval by: none recorded)
Implementation: implemented
Verification: failed
Evidence: valid
Evidence refs: EVIDENCE-002
Supersedes: none
Superseded by: none

## Objective

围绕 `SPEC-001` 把统一 AIOps 平台从意图和行为规格拆成可执行的方案目录。目录需要让后续实施者能按阶段找到架构、契约、组件、验证和运维治理要求，并能把每项实现追溯回需求和验收条件。

## Acceptance conditions

- AC-1: `docs/plans/implementation/README.md` 提供完整目录、依赖顺序、输入输出和阶段门禁。
- AC-2: 契约文档覆盖 Incident API、Action Wrapper、OpenClaw Adapter、人工审批回调四个边界。
- AC-3: 组件文档覆盖 Incident API、StackStorm、OpenClaw、notification-hub、执行域和 Incident Dashboard。
- AC-4: 方案建立 REQ-001 至 REQ-008、AC-1 至 AC-11、组件和验证项之间的追溯表。
- AC-5: 文档链接和仓库路径检查通过，未触碰受保护路径或生产副作用脚本。

## Scope

- Target entities: `SPEC-001`, `ARCH-001`, `MOD-INCIDENT`, `MOD-ORCHESTRATION`, `MOD-AI`, `MOD-APPROVAL`, `MOD-EXECUTION`, `CONTRACT-INCIDENT-API`, `CONTRACT-ACTION-WRAPPER`, `CONTRACT-AI-ADAPTER`, `CONTRACT-APPROVAL-CALLBACK`
- ChangeSet: `CHANGE-002`
- Write scope: `docs/plans/implementation/**`, `docs/plans/TASK-002-aiops-implementation-plan.md`, `engineering/tasks/TASK-002.yaml`, `engineering/tasks/TASK-002.json`, `engineering/changesets/CHANGE-002.yaml`, `engineering/changesets/CHANGE-002.json`, `engineering/changesets/CHANGE-002.baseline.json`, `engineering/evidence/EVIDENCE-002.yaml`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`, `**/.env`, `**/config/channels.yaml`, `**/data/**`, `**/certs/**`, `**/nginx/ssl/**`, `../06_vps_infra_lanshi-dev/.secrets-scan-ignore`, `../06_vps_infra_lanshi-dev/services/tempmail/`
- Dependencies: `SPEC.md`, `AGENTS.md`, `docs/plans/task-record.md`, `engineering/epe.yaml`

## Design notes (design → code)

本任务只新增设计和治理文档，不实现平台代码。目录以 `SPEC-001` 为上位规格，先定义公共契约，再安排组件实施和阶段验证。所有尚未获得负责人确认的架构选择保持 `draft`，不把计划状态写成批准状态。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `SPEC-001` | `SPEC.md` | `docs/plans/implementation/01-scope-and-governance.md` |
| `ARCH-001` | `docs/plans/implementation/02-target-architecture.md` | `docs/plans/implementation/06-verification-and-rollout.md` |
| `CONTRACT-INCIDENT-API` | `docs/plans/implementation/03-contracts/incident-api.md` | `docs/plans/implementation/06-verification-and-rollout.md` |
| `CONTRACT-ACTION-WRAPPER` | `docs/plans/implementation/03-contracts/action-wrapper.md` | `docs/plans/implementation/06-verification-and-rollout.md` |
| `CONTRACT-AI-ADAPTER` | `docs/plans/implementation/03-contracts/ai-adapter.md` | `docs/plans/implementation/06-verification-and-rollout.md` |
| `CONTRACT-APPROVAL-CALLBACK` | `docs/plans/implementation/03-contracts/approval-callback.md` | `docs/plans/implementation/06-verification-and-rollout.md` |

## Baseline / reproduction

Feature baseline recorded at `2026-12-21T07:20:40Z` UTC. The repository contains `SPEC.md`, templates and EPE configuration. Platform code directories are not created. Existing worktree changes belong to the repository setup and are outside this task's write scope.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| Docs links and paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . docs/plans/TASK-002-aiops-implementation-plan.md docs/plans/implementation` | passed | `engineering/evidence/EVIDENCE-002.yaml` |
| EPE check | `/home/lanshi/.local/bin/epe check --root . --task TASK-002` | failed | EPE-DESIGN-MISSING, EPE-GATE-APPROVAL, EPE-VERIFY-NO-CHECKS |
| EPE verify | `/home/lanshi/.local/bin/epe verify --root . TASK-002` | failed | EPE-VERIFY-NO-CHECKS |

## Verification result notes

文档链接和仓库路径检查在 `2026-12-21T07:39:22Z` UTC 通过，证据记录为 `EVIDENCE-002`。EPE 综合门禁在 `2026-12-21T07:36:33Z` UTC 仍失败。当前仓库缺少 EPE 设计注册文件，`engineering/policies/verification.yaml` 没有必需检查项，medium 风险任务也没有可信批准记录。这些缺口未由本任务代为批准或伪造。

## Risks / open questions

- `SPEC-001` 的 Open questions 仍需平台负责人确认，特别是 StackStorm 部署编排、OpenClaw 当前 API、审批语义映射和平台代码目录。
- 本任务只建立文档目录，未证明组件可运行。每个阶段的实现必须补充真实测试和证据。
- 当前工作区根目录的 `notification-hub/` 是未跟踪副本，方案将已跟踪的 `../06_vps_infra_lanshi-dev/services/notification-hub/` 作为人工接入基线。
