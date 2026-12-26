---
schema_version: 1
id: TASK-005
type: Task
name: "Multi-user access and multi-machine platform management"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-005 — 多用户与多机器统一管理

Owner: dsh-pi
Protocol: v2
Type: feature
Tier: T3
Tooling: repo-native (client=DeepSeek Harness dsh-pi, date=2026-12-22)
Risk: medium
Design status: approved (repository owner explicit instruction in session, 2026-12-25; no EPE signature)
Implementation: implemented
Verification: passed (local checks recorded below; EPE design approval gate may block)
Evidence: unknown (recorded; validity not self-certified)
Evidence refs: EVIDENCE-007, latest `engineering/evidence/RUN-*/evidence.json` from `epe verify`
Supersedes: none
Superseded by: none

## Objective

在现有统一 AIOps 平台上实现多用户身份/RBAC 与多机器注册、Incident 机器作用域、
每机器脚本清单及受控 SSH 路由，使一位用户可统一管理三至四台机器并为后续协作者
接入保留最小权限与审计能力；不破坏旧版单 Token 与本地脚本模式。

## Acceptance conditions

- AC-1: 管理员可创建、更新、停用用户与创建/撤销/过期 API Token；Token 仅存摘要，明文只返回一次，不出现在列表、审计或数据库中；旧 `AIOPS_API_TOKEN` 继续工作。
- AC-2: 角色边界生效：viewer 只读，operator 可执行 Incident 写操作/审批但不能管理用户或机器，admin 可管理用户/Token/机器；用户 Token 的操作者身份不可由请求体冒充。
- AC-3: 可注册/查询/更新/启停多台机器，机器记录含传输方式、环境、标签与心跳状态；注册配置可在启动时幂等同步；重复/非法字段被拒绝。
- AC-4: Incident 可关联 `machine_id`（显式或按 target 解析），未知/禁用机器被拒绝；Incident 列表与审计支持 `machine_id` 过滤，恢复工作流载荷携带机器标识；旧无机器 Incident 行为不变。
- AC-5: 机器只读盘点报告可上报与查询，校验 schema/计数并更新 `last_seen_at`；非法/超大报告被拒绝；`aiops-scripts` 支持 `machine_id` 输出。
- AC-6: Action Wrapper 按目标机器路由每机器脚本清单：本地目标、SSH 替身目标、禁用/未知机器、未登记 Action、SHA-256 漂移与固定 argv/幂等别名均有测试；不配置机器注册表时旧行为保持。
- AC-7: PostgreSQL 迁移包含新增表/列且可重复执行；Dashboard 显示机器筛选/机器列表；文档、任务记录、证据与完整 pytest/链接检查同步更新。

## Scope

- Target entities: `SPEC-001`, `ARCH-001`, `MOD-CORE`, `MOD-INCIDENT`, `MOD-ORCHESTRATION`, `MOD-DASHBOARD`, `CONTRACT-INCIDENT-API`, `CONTRACT-ACTION-WRAPPER`, `TASK-005`, `ADR-002`
- ChangeSet: `CHANGE-005`
- Write scope: `SPEC.md`, `README.md`, `docs/operations.md`, `docs/plans/TASK-005-multi-user-multi-machine.md`, `docs/plans/implementation/08-decisions/ADR-002-multi-user-multi-machine.md`, `docs/plans/implementation/08-decisions/README.md`, `docs/plans/implementation/03-contracts/incident-api.md`, `docs/plans/implementation/03-contracts/action-wrapper.md`, `docs/plans/implementation/README.md`, `src/aiops/**`, `tests/**`, `migrations/**`, `dashboard/**`, `deploy/**`, `pyproject.toml`, `engineering/tasks/TASK-005.yaml`, `engineering/tasks/TASK-005.json`, `engineering/changesets/CHANGE-005.yaml`, `engineering/changesets/CHANGE-005.json`, `engineering/changesets/CHANGE-005.baseline.json`, `engineering/evidence/EVIDENCE-007.yaml`, `engineering/evidence/RUN-*/**`, `engineering/audit/events.jsonl`, `engineering/epe.yaml`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`, `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`, `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline, `ADR-001` approved, `CONTRACT-INCIDENT-API`, `CONTRACT-ACTION-WRAPPER`, `AGENTS.md` current, `docs/plans/task-record.md` v2, `engineering/epe.yaml` schema-1

## Design notes (design → code)

- 身份：`users`/`user_tokens` 表与 `src/aiops/identity.py`；Token 摘要索引查询，
  过期、撤销、停用用户均返回统一 401；`AIOPS_API_TOKEN` 映射为 `service`
  管理员主体。角色检查集中在 API 依赖与路由 actor 绑定，服务层保留原有逻辑。
- 机器：`machines`/`machine_inventories`/`platform_audit_events` 表与
  `src/aiops/machine_config.py`、`src/aiops/machines.py`；`AIOPS_MACHINE_REGISTRY`
  启动同步，API 机器 CRUD/心跳/盘点上报；`Incident.machine_id` 可选关联。
- 脚本路由：`src/aiops/action_wrapper/machine_router.py` 按机器清单构建独立
  Action Registry 与执行器（本地/SSH），`wrapper.py` 按 target 解析并阻止清单
  Action 跨机器回退；SSH 使用固定 argv + `sha256sum` 校验，测试注入假 SSH。
- 盘点：`script_inventory.build_inventory` 增加 `machine_id`，文档说明本机
  盘点后通过认证 API 上报；不新增远程扫描能力。
- 兼容：未配置 `AIOPS_MACHINE_REGISTRY` 时 Wrapper 保持既有单清单行为；
  `AIOPS_API_TOKEN` 行为不变；无 `machine_id` 的 Incident 与旧测试保持有效。
- 采纳工作区既有未提交的运行时绑定审计实现（`runtime_binding.py` 及对应测试/
  文档/pyproject 改动），修复其只识别固定前缀导致临时目录漏报的问题后纳入本任务。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `MOD-CORE` / 用户 | `src/aiops/identity.py`, `src/aiops/models.py`, `src/aiops/schemas.py`, `src/aiops/api.py` | `tests/test_multi_user_machine.py::test_users_tokens_rbac_and_actor_binding` |
| 机器注册/盘点 | `src/aiops/machine_config.py`, `src/aiops/machines.py`, `src/aiops/models.py`, `src/aiops/api.py` | `tests/test_multi_user_machine.py::test_machine_registry_sync_and_api` / `test_machine_inventory_upload_and_heartbeat` |
| Incident 机器作用域 | `src/aiops/models.py`, `src/aiops/service.py`, `src/aiops/schemas.py`, `migrations/postgres/0002_multi_user_machines.sql` | `tests/test_multi_user_machine.py::test_incident_machine_scope_and_filters` |
| `MOD-ORCHESTRATION` / 机器路由 | `src/aiops/action_wrapper/machine_router.py`, `src/aiops/action_wrapper/registry.py`, `src/aiops/action_wrapper/wrapper.py` | `tests/test_machine_actions.py` |
| 盘点 CLI | `src/aiops/script_inventory.py`, `src/aiops/runtime_binding.py` | `tests/test_script_management.py` |
| `MOD-DASHBOARD` | `dashboard/index.html`, `dashboard/app.js` | `tests/test_pack_and_dashboard.py` |
| 文档/部署 | `README.md`, `docs/operations.md`, `deploy/machines.example.yaml` | docs link check |

## Baseline / reproduction

Feature baseline recorded at 2026-12-22 UTC in `/mnt/data/Projects/Systems/03_aiops`
on HEAD `08fff3d` plus pre-existing uncommitted work: `src/aiops/runtime_binding.py`,
`docs/operations.md`, `pyproject.toml`, `tests/test_script_management.py`. The
baseline test run `.venv/bin/pytest -q -o addopts='' --disable-warnings --maxfail=1`
failed in the pre-existing runtime-binding test because candidate paths under
temporary directories were filtered out; all other tests passed (62 passed, 2
skipped). Protected secret files were not read, printed, hashed into evidence, or
committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| Full pytest suite | `.venv/bin/pytest -q -o addopts='' --disable-warnings` (cwd repo root; 2026-12-22T11:12:30Z–11:12:34Z) | passed (exit 0; 73 passed, 2 skipped) | `data/full-pytest-task005.log` |
| Focused multi-user/machine tests | `.venv/bin/pytest -q -o addopts='' tests/test_multi_user_machine.py tests/test_machine_actions.py --disable-warnings` (cwd repo root; 2026-12-22T11:12:35Z–11:12:37Z) | passed (exit 0; 9 passed) | `data/focused-task005.log` |
| PostgreSQL migration/API integration | `AIOPS_TEST_POSTGRES_URL=postgresql://postgres:test@127.0.0.1:<ephemeral>/aiops_test .venv/bin/pytest -q -o addopts='' tests/test_persistence.py::test_postgres_migration_and_api_integration --disable-warnings` (cwd repo root; ephemeral `postgres:16-alpine` container removed after run; 2026-12-22T11:10:39Z–11:10:40Z) | passed (exit 0; 1 passed; 2 migrations applied twice idempotently) | `data/postgres-task005.log` |
| Real machine scripts | `AIOPS_SCRIPT_MANIFEST=$PWD/data/scripts-manifest.yaml .venv/bin/pytest -q -o addopts='' tests/test_machine_scripts_real.py --disable-warnings` (cwd repo root; 2026-12-22T11:10:53Z–11:10:59Z) | passed (exit 0; 1 passed) | `data/machine-real-task005.log` |
| Compose config | `POSTGRES_PASSWORD=x AIOPS_API_TOKEN=y AIOPS_CALLBACK_SECRET=z docker compose -f deploy/docker-compose.yml config` (cwd repo root) | passed (exit 0; config validated, nothing deployed) | recorded in this task record |
| Whitespace check | `git diff --check` (cwd repo root) | passed (exit 0) | recorded in this task record |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . README.md SPEC.md docs/operations.md docs/plans/TASK-005-multi-user-multi-machine.md docs/plans/implementation/08-decisions/ADR-002-multi-user-multi-machine.md docs/plans/implementation/08-decisions/README.md docs/plans/implementation/03-contracts/incident-api.md docs/plans/implementation/03-contracts/action-wrapper.md docs/plans/implementation/README.md migrations/README.md` | passed after final edit (exit 0; see log) | `data/docs-check-task005.log` |
| EPE check | `/home/lanshi/.local/bin/epe check --root . --task TASK-005` (cwd repo root; final log captured after EPE verify) | blocked: draft owner approval missing (`EPE-GATE-APPROVAL`); architecture/mapping checks and `epe verify` pytest-suite run recorded, remaining gate detail in log | `data/epe-check-task005.txt` |
| EPE verify | `/home/lanshi/.local/bin/epe verify --root . TASK-005` (cwd repo root; latest run captured in log) | passed (exit 0; pytest-suite policy executed, RUN evidence generated) | `data/epe-verify-task005.txt`, latest `engineering/evidence/RUN-*/evidence.json` |

## Risks / open questions

- `ADR-002` 与 `TASK-005` 设计状态为 `draft`，未伪造批准签名；仓库所有者审批后可更新为 `approved`。
- EPE 完成门禁在缺少可信设计审批（以及由未提交/未批准变更引起的基线/证据新鲜度门禁）时会阻断；本地测试、文档检查与 `epe verify` 已单独记录，不能替代审批。
- 尚未获得三至四台真实机器的地址、SSH 账号与清单信息；本任务实现平台能力并用 SSH 替身验证，不进行真实远程连接或生产副作用。
- 现有 SSH 实现沿用 `paramiko` 默认主机密钥策略；生产前需确认严格 host key 策略与最小权限账号。
- 机器注册配置文件与数据库记录在启动时同步，API 对注册来源机器的启停修改会在下次启动被配置覆盖；后续如需双向权威需另行决策。
