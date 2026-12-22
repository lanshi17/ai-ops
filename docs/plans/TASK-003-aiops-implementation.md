---
schema_version: 1
id: TASK-003
type: Task
name: "Unified AIOps Platform implementation"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-003 — Unified AIOps Platform implementation

Owner: dsh-pi
Protocol: v2
Type: feature
Tier: T3
Tooling: repo-native (client=DeepSeek Harness dsh-pi, date=2026-12-21)
Risk: medium
Design status: approved (approval by: repository owner instruction, 2026-12-21)
Implementation: implemented
Verification: passed (local checks; production rollout not run)
Evidence: unknown (recorded; validity not self-certified)
Evidence refs: EVIDENCE-003, EVIDENCE-004, EVIDENCE-005
Supersedes: none
Superseded by: none

## Objective

按 [implementation plan](implementation/README.md) 把设计契约落成可运行的平台代码，覆盖
Incident API 与 PostgreSQL 迁移、Alertmanager/Zabbix 规范化、统一 Action Wrapper
与既有脚本纳管、Linux/Docker/Kubernetes Runners、OpenClaw Adapter、notification-hub
审批与 HMAC 回调、StackStorm packs、Dashboard、审计/指标与部署模板，并用正向与
负向测试验证 AC-1 至 AC-11 的主要契约。

## Acceptance conditions

- AC-1: Alertmanager/Zabbix Webhook 规范化并生成或按 fingerprint 去重 Incident，契约与 API 测试通过。
- AC-2: Action Wrapper 实现统一 JSON 输入输出、注册表、Schema/目标/元字符/超时/幂等，并以 Wrapper 纳管既有脚本而不重写。
- AC-3: Linux、Docker、Kubernetes Runners 受白名单、校验与超时约束，正向/负向测试通过。
- AC-4: OpenClaw Adapter 完成脱敏、调用、JSON Schema、Action 白名单与本地风险重判，非法输出被拒绝。
- AC-5: notification-hub 通知模板与 HMAC 回调完成签名、时间窗、过期、参数摘要绑定、幂等及 confirm/cancel 映射。
- AC-6: Incident API 状态机、时间线、审批、审计、指标、并发去重与重启恢复测试通过，PostgreSQL 迁移可重复执行。
- AC-7: StackStorm packs、Dashboard 与部署模板落地，文档链接/路径检查与 Compose 配置检查通过。

## Scope

- Target entities: `SPEC-001`, `ARCH-001`, `TASK-003`, `MOD-INGEST`, `MOD-INCIDENT`,
  `MOD-ORCHESTRATION`, `MOD-AI`, `MOD-APPROVAL`, `MOD-EXECUTION`, `MOD-DASHBOARD`,
  `CONTRACT-INCIDENT-API`, `CONTRACT-ACTION-WRAPPER`, `CONTRACT-AI-ADAPTER`,
  `CONTRACT-APPROVAL-CALLBACK`, `COMP-INCIDENT-API`, `COMP-STACKSTORM-PACK`,
  `COMP-OPENCLAW-ADAPTER`, `COMP-NOTIFICATION-APPROVAL`, `COMP-EXECUTION-RUNNERS`,
  `COMP-INCIDENT-DASHBOARD`.
- ChangeSet: `CHANGE-003`
- Write scope: `pyproject.toml`, `.gitignore`, `.dockerignore`, `README.md`,
  `AGENTS.md`, `docs/plans/TASK-002-aiops-implementation-plan.md`,
  `my_vps_infra/**`, `src/aiops/**`, `tests/**`, `migrations/**`, `dashboard/**`, `stackstorm/**`,
  `deploy/**`, `docs/operations.md`, `docs/plans/TASK-003-aiops-implementation.md`,
  `docs/plans/implementation/README.md`,
  `docs/plans/implementation/06-verification-and-rollout.md`,
  `docs/plans/implementation/08-decisions/ADR-001-platform-boundaries.md`,
  `engineering/tasks/TASK-003.yaml`, `engineering/tasks/TASK-003.json`,
  `engineering/changesets/CHANGE-003.yaml`, `engineering/changesets/CHANGE-003.json`,
  `engineering/changesets/CHANGE-003.baseline.json`,
  `engineering/evidence/EVIDENCE-003.yaml`, `engineering/evidence/EVIDENCE-004.yaml`,
  `engineering/evidence/EVIDENCE-005.yaml`.
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`,
  `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`,
  `**/data/**`, `**/certs/**`, `**/nginx/ssl/**`.
- Dependencies: `SPEC-001` approved, `AGENTS.md` current, `docs/plans/task-record.md` v2,
  `engineering/epe.yaml` schema-1, `docs/plans/implementation/README.md` approved.

## Design notes (design → code)

- 代码落在 `src/aiops/`；`dashboard/` 由 API 静态托管；StackStorm packs 位于
  `stackstorm/packs/aiops` 与 `stackstorm/packs/ops_ai`；部署模板在 `deploy/`。
- Incident API 是状态与策略权威，状态机独立于 StackStorm；人工等待通过审批记录与
  新恢复工作流继续，审批绑定 action + params hash、过期和操作者。
- AI 输出视为不可信输入，先经本地 JSON Schema 与 Action 注册表/风险策略复核，再写入
  Incident；低风险自动执行要求 Action 白名单与策略同时允许。
- Action Wrapper 只接受注册 Action 与校验参数，不拼接 Shell 命令；既有脚本通过
  固定 argv 调用且不修改脚本内容；危险 Action 通过持久化幂等键/锁阻止重复副作用。
- 回调使用 HMAC-SHA256 覆盖 timestamp + raw body，校验时间窗、action 绑定、参数
  摘要、过期与一次性记录；重放返回原结果而不重复触发工作流。
- 设计批准状态已按仓库所有者 2026-12-21 指令更新为 `approved`（见 `SPEC.md`、
  `docs/plans/implementation/` 架构/契约/组件文档与 ADR-001）；实现选择与批准记录见 ADR-001。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `MOD-INGEST` | `src/aiops/ingest.py`, `/api/v1/webhooks/*` | `tests/test_ingest.py` |
| `MOD-INCIDENT` / `CONTRACT-INCIDENT-API` | `src/aiops/{api,service,state_machine,models,security}.py`, `migrations/postgres/0001_initial.sql` | `tests/test_incident_api.py`, `tests/test_persistence.py` |
| `MOD-ORCHESTRATION` / `CONTRACT-ACTION-WRAPPER` | `src/aiops/action_wrapper/`, `stackstorm/packs/aiops/` | `tests/test_action_wrapper.py`, `tests/test_pack_and_dashboard.py` |
| `MOD-AI` / `CONTRACT-AI-ADAPTER` | `src/aiops/ai/`, `stackstorm/packs/ops_ai/` | `tests/test_ai_adapter.py` |
| `MOD-APPROVAL` / `CONTRACT-APPROVAL-CALLBACK` | `src/aiops/approvals/`, callback endpoint | `tests/test_approval_callback.py` |
| `MOD-EXECUTION` | `src/aiops/runners/` | `tests/test_runners.py` |
| `MOD-DASHBOARD` | `dashboard/` | `tests/test_pack_and_dashboard.py` |
| `ARCH-001` | `deploy/`, `docs/operations.md` | Compose config + docs link check |

## Baseline / reproduction

Feature baseline recorded at 2026-12-21T08:27:30Z UTC in
`/mnt/data/Projects/Systems/03_aiops`. Existing workspace changes (TASK-002 design
docs and external deployment setup) belong to repository setup and were not
reverted or claimed as new work. Protected secret files were never
read, printed, hashed into evidence, or committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| Python test suite | `.venv/bin/pytest -q` (cwd repo root) | passed (exit 0; 48 passed, 1 skipped) | `EVIDENCE-003` |
| Current worktree regression suite | `.venv/bin/pytest -o addopts='' -q` (cwd repo root); same suite also run by EPE verify policy | passed (exit 0; 56 passed, 1 skipped) | latest EPE `RUN-*` evidence in `engineering/evidence/` |
| PostgreSQL migration/API | `AIOPS_TEST_POSTGRES_URL=postgresql://postgres:test@127.0.0.1:32770/aiops_test .venv/bin/pytest -q tests/test_persistence.py::test_postgres_migration_and_api_integration` | passed (exit 0; ephemeral `postgres:16-alpine` container, migration applied twice) | `EVIDENCE-005` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . README.md docs/operations.md docs/plans/TASK-003-aiops-implementation.md docs/plans/implementation migrations/README.md deploy/stackstorm/README.md stackstorm/packs/aiops/sensors/README.md` | passed (exit 0) | `EVIDENCE-004` |
| Compose config | `POSTGRES_PASSWORD=x AIOPS_API_TOKEN=y AIOPS_CALLBACK_SECRET=z docker compose -f deploy/docker-compose.yml config` | passed (exit 0; config validated, nothing deployed) | recorded in this task record |
| notification-hub baseline | dependency-free Node validation/security/redact/config tests via `tests/test_pack_and_dashboard.py` | passed; full `npm test` needs optional `better-sqlite3` missing from local `node_modules` | recorded in this task record |
| EPE design registration | `/home/lanshi/.local/bin/epe inspect --root .`; `/home/lanshi/.local/bin/epe mapping validate --root .`; `/home/lanshi/.local/bin/epe graph build --root .` | passed: 22 registered entities, mappings complete, graph published (368 nodes / 318 edges) | `engineering/approvals/**`, `docs/plans/implementation/**`, `engineering/contracts/**` |
| EPE signed approvals | `/home/lanshi/.local/bin/epe design approve --root . --record ... <entity>` for all 22 current entities | passed: 23 signed records (22 current + 1 historical stale ARCH-001 record); identity `repository-owner` verified by SSH key configured in `engineering/epe.yaml` | `engineering/approvals/APPROVAL-*.json` |
| EPE check (initial implementation baseline) | `/home/lanshi/.local/bin/epe check --root . --task TASK-003` | passed (exit 0): design, mapping, architecture, scope, required-check and evidence gates | recorded in this task record |
| EPE check (current worktree) | `/home/lanshi/.local/bin/epe check --root . --task TASK-003` | blocked (exit 1): `EPE-GATE-APPROVAL` / `EPE-GATE-DESIGN` for `ARCH-001`, `TASK-003`, `COMP-NOTIFICATION-APPROVAL`; design docs changed after the last signed approvals and the owner signing key is not available in this session | recorded in this task record |
| EPE verify | `/home/lanshi/.local/bin/epe verify --root . TASK-003` | passed (exit 0): pytest suite run, valid RUN evidence and audit event generated | latest `engineering/evidence/RUN-*/evidence.json` |

PostgreSQL note: the first ephemeral start attempt was attempted while the
database was still initializing and failed with `the database system is starting
up`; a readiness probe (`psql select 1`) was added and the integration test then
passed as recorded in `EVIDENCE-005`. No source change was required for that
environment readiness issue.

## Risks / open questions

- `SPEC-001`, the implementation architecture docs and ADR-001 are marked
  `approved` by repository owner instruction (2026-12-21). Production approval,
  StackStorm image versions, OpenClaw actual `/v1/responses` contract, backup
  RPO/RTO and rollout thresholds still need the platform owner.
- The tracked notification-hub full Node test suite requires `better-sqlite3`
  from its container runtime; local workspace `node_modules` lacks it. The
  platform's generated payload is cross-validated against the tracked
  validation module, and pure baseline tests pass.
- No production host, Compose side-effect script, secret file, or real callback
  secret was used. PostgreSQL integration used an ephemeral local container.
- The EPE design graph and `pytest-suite` verification policy pass, and
  `epe verify` records valid `RUN-*` evidence. After the later repository
  decoupling commits edited `ARCH-001`, `TASK-003`, and
  `COMP-NOTIFICATION-APPROVAL`, the existing signed approvals no longer cover
  their current revisions; `epe check` therefore blocks on
  `EPE-GATE-APPROVAL`/`EPE-GATE-DESIGN` until the repository owner re-signs
  those design revisions with the owner key. The manual
  `EVIDENCE-003/004/005` records retain `validity: unknown`; the
  EPE-generated `RUN-*` evidence carries computed validity. `epe changeset
  conflicts` still reports conservative overlap with TASK-002's existing
  `docs/plans/implementation/**` scope.
