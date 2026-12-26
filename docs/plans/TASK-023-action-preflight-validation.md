---
schema_version: 1
id: TASK-023
type: Task
name: "Side-effect-free Action Wrapper preflight validation"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-023 — Action Wrapper 无副作用预检验证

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
Evidence refs: latest `engineering/evidence/EVIDENCE-025.yaml`
Supersedes: none
Superseded by: none

## Objective

为统一纳管的本地脚本 Action 提供无副作用的预检模式：`ActionWrapper.validate_payload`/
`validate_stdin` 与 CLI `aiops.action_wrapper --validate-only` 复用既有输入契约、
目标/机器路由白名单、Action Schema 与危险字符校验，返回统一包装输出及
Action 元数据（风险、人工审批、只读、自动执行、超时、来源脚本、解析出的
machine_id），标记 `would_execute=false`，但不调用 handler/health check、不写入
幂等状态库、不创建选定的 action_state SQLite 文件。便于在执行/审批前验证本机
脚本 Action 请求格式、参数和权限边界，绝不替代审批或产生执行副作用。

## Acceptance conditions

- AC-1: `ActionWrapper` 新增 `validate_payload(payload)` 与 `validate_stdin(raw)`；复用 `_validate_top_level`/`_validate_action`；成功返回统一输出字段（`success:true`、`result.valid:true`、`would_execute:false`、Action 元数据含 `name`/`risk_level`/`requires_human`/`auto_execute`/`read_only`/`deduplicate`/`timeout_seconds`/`category`/`source_script`、`machine_id`），失败使用既有错误码（2 validation、3 unknown action、4 forbidden target）与脱敏 details；不调用 handler/health check/idempotency store。
- AC-2: CLI `--validate-only` 与 `--list-actions` 互斥；支持 `--input` 或 stdin；读取/JSON 错误返回统一失败输出并 exit 2；validate-only 模式不创建/写入 `AIOPS_ACTION_STATE_DB` 指定的 state DB（Settings override 空路径）。
- AC-3: 测试覆盖合法本机脚本 Action 预检（不执行、不产生 marker、不创建 DB）、schema 错误、未知 Action、未授权 target、脱敏危险字符、malformed JSON、机器注册表路由（解析 machine_id、禁用机器 4、机器独立 manifest Action）、输出符合 action-wrapper 输出 schema；真实本机 `host.auto_clean.apply` 预检有效且返回 high/requires_human，不执行脚本、不创建 state DB。
- AC-4: README/操作文档/动作契约补充 `--validate-only` 语义（只验证、不执行、不替代审批）；任务/证据/全量 pytest/文档检查/Compose/临时 PostgreSQL 迁移/EPE verify 同步并提交，审批缺失如实记录。

## Scope

- Target entities: `MOD-ORCHESTRATION`, `MOD-EXECUTION`, `TASK-023`
- ChangeSet: `CHANGE-023`
- Write scope: `README.md`, `docs/operations.md`, `docs/plans/TASK-023-action-preflight-validation.md`, `docs/plans/implementation/03-contracts/action-wrapper.md`, `src/aiops/action_wrapper/__main__.py`, `src/aiops/action_wrapper/wrapper.py`, `tests/test_action_preflight.py`, `engineering/tasks/TASK-023.*`, `engineering/changesets/CHANGE-023.*`, `engineering/evidence/EVIDENCE-025.yaml`, `engineering/evidence/RUN-*/**`, `engineering/audit/events.jsonl`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`, `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`, `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline, `CONTRACT-ACTION-WRAPPER` v1, `AGENTS.md` current, `docs/plans/task-record.md` v2, `engineering/epe.yaml` schema-1, `TASK-022` implemented

## Design notes (design → code)

- `validate_payload` 在启动计时后只调用 `_validate_top_level` 与 `_validate_action`，
  成功后构造 `result` 元数据并返回 `_output(success=True, ...)`；任何
  `WrapperFailure` 通过 `_fail_output` 返回统一错误结构，不从 `idempotency_store`
  读取或写入，不创建 `ActionContext`，不调用 handler/health check。
- `_validate_action` 已包含机器路由、禁用机器拒绝、每机器 manifest Action 隔离、
  目标白名单、Schema 和危险字符检查；预检直接复用保证语义与执行一致。
- CLI `--validate-only` 将 `Settings` 深拷贝（dataclasses.replace）并把
  `action_state_db_path` 置空，再构建 Wrapper，防止只读预检创建/触碰状态库。
  互斥参数使用 argparse 校验或显式拒绝。
- 本机真实预检使用未入库 `data/scripts-manifest.yaml` 的 `host.auto_clean.apply`
  （schema 仅允许空对象、high/requires_human），只写临时 JSON 输入到 data/，不
  运行脚本或修改主机。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `MOD-ORCHESTRATION` / preflight method | `src/aiops/action_wrapper/wrapper.py` | `tests/test_action_preflight.py` |
| `MOD-EXECUTION` / CLI | `src/aiops/action_wrapper/__main__.py` | `tests/test_action_preflight.py`, local preflight artifact |
| 契约/文档 | `docs/plans/implementation/03-contracts/action-wrapper.md`, docs | docs link check |

## Baseline / reproduction

Feature baseline at 2026-12-22T14:50:00Z UTC in
`/mnt/data/Projects/Systems/03_aiops` on HEAD `fcd48fe` (clean worktree).
Exploratory script validation would execute the script: there is no side-effect-free
preflight mode; `ActionWrapper.execute` always initializes/uses idempotency state
and invokes handlers. Protected secret files were not read, printed, hashed into
evidence, or committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| Full pytest suite | `.venv/bin/pytest -q -o addopts='' --disable-warnings` (cwd repo root; 2026-12-22T14:50:14Z–14:50:20Z) | passed (exit 0; 113 passed, 3 skipped) | `data/full-pytest-task023.log` |
| Focused preflight/wrapper/machine/report tests | `.venv/bin/pytest -q -o addopts='' tests/test_action_preflight.py tests/test_action_wrapper.py tests/test_machine_actions.py tests/test_machine_reporting.py --disable-warnings` (2026-12-22T14:50:20Z–14:50:21Z) | passed (exit 0; 26 passed) | `data/focused-task023.log` |
| Real machine scripts | `AIOPS_SCRIPT_MANIFEST=$PWD/data/scripts-manifest.yaml .venv/bin/pytest -q -o addopts='' tests/test_machine_scripts_real.py --disable-warnings` (2026-12-22T14:50:22Z–14:50:27Z) | passed (exit 0; 1 passed) | `data/machine-real-task023.log` |
| Ephemeral PostgreSQL migrations/API | docker `postgres:16-alpine`; both URL forms `Applied 4 migration file(s)` exit 0; migration/API integration passed (2026-12-22T14:50:30Z–14:50:31Z) | passed (exit 0) | `data/postgres-task023.log` |
| Local real preflight (no execution) | `AIOPS_SCRIPT_MANIFEST=$PWD/data/scripts-manifest.yaml AIOPS_ALLOWED_TARGETS=local AIOPS_ACTION_STATE_DB=$PWD/data/preflight-task023-state.db AIOPS_PROD_SCRIPTS_ENABLED=false .venv/bin/python -m aiops.action_wrapper --validate-only --input data/local-preflight-task023-input.json`; invalid params request with `{"unexpected":true}` (2026-12-22T14:49:54Z) | valid exit 0 (`success=true, valid=true, would_execute=false, risk_level=high, requires_human=true, auto_execute=false, read_only=false, source_script=scripts/auto-clean.sh, machine_id=null`); invalid exit 2 (`VALIDATION_ERROR` schema reason); no state DB file created; no execution marker; script not executed | `data/local-preflight-task023.log`, `data/local-preflight-task023.json`, `data/local-preflight-task023-bad.json`, `data/local-preflight-task023-verify.json` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . README.md SPEC.md docs/operations.md docs/plans/TASK-005-multi-user-multi-machine.md docs/plans/TASK-006-local-machine-onboarding.md docs/plans/TASK-007-script-audit-incidents.md docs/plans/TASK-008-local-script-dispositions.md docs/plans/TASK-009-machine-script-catalog.md docs/plans/TASK-010-masked-secret-scan.md docs/plans/TASK-011-incident-dashboard-disposition.md docs/plans/TASK-012-unreadable-duplicate-dispositions.md docs/plans/TASK-013-dashboard-browser-e2e.md docs/plans/TASK-014-machine-heartbeat.md docs/plans/TASK-015-machine-scoped-users.md docs/plans/TASK-016-railway-docker-lab-lanshi-dev.md docs/plans/TASK-017-dashboard-user-admin.md docs/plans/TASK-018-action-catalog-upload.md docs/plans/TASK-019-machine-inventory-history.md docs/plans/TASK-020-inventory-snapshots-diff.md docs/plans/TASK-021-inventory-diff-metadata.md docs/plans/TASK-022-manifest-scan-roots.md docs/plans/TASK-023-action-preflight-validation.md docs/plans/implementation/08-decisions/ADR-002-multi-user-multi-machine.md docs/plans/implementation/08-decisions/README.md docs/plans/implementation/03-contracts/incident-api.md docs/plans/implementation/03-contracts/action-wrapper.md docs/plans/implementation/README.md migrations/README.md` | passed after final edit (exit 0; see log) | `data/docs-check-task023.log` |
| Compose config / whitespace | `POSTGRES_PASSWORD=x AIOPS_API_TOKEN=y AIOPS_CALLBACK_SECRET=z docker compose -f deploy/docker-compose.yml config`; `git diff --check` | passed (exit 0; no deployment) | recorded in this task record |
| EPE check / verify | `/home/lanshi/.local/bin/epe check --root . --task TASK-023`; `/home/lanshi/.local/bin/epe verify --root . TASK-023` | check blocked only by draft design owner approval (log); verify passed with pytest-suite RUN evidence | `data/epe-check-task023.txt`, `data/epe-verify-task023.txt`, latest `engineering/evidence/RUN-*/evidence.json` |

## Risks / open questions

- 预检只验证 Wrapper 契约/路由/Schema/权限与注册状态，不验证远端主机脚本是否存在/摘要一致（那需要执行或额外受控读取），也不授予执行权限；真正执行仍需审批与 Runner 约束。
- 预检对本地脚本只验证 manifest 注册/Schema，不读取脚本内容；`host.auto_clean.apply` 仅验证请求，不运行。
- 真实 Railway/lab/lanshi-dev 远程执行与部署仍待所有者授权/提供地址密钥，本轮未执行。
