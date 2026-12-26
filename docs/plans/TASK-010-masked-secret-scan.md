---
schema_version: 1
id: TASK-010
type: Task
name: "Masked inline-secret scan integrated with machine reports and Incidents"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-010 — 脱敏内联凭据扫描与机器报告/Incident 集成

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
Evidence refs: latest `engineering/evidence/EVIDENCE-012.yaml`
Supersedes: none
Superseded by: none

## Objective

为本机运维脚本增加可复用的只读内联凭据扫描：只输出脱敏元数据（路径、行号、
凭据键/模式、严重级别、稳定指纹），绝不输出/存储凭据值；支持独立 CLI 与
`aiops-machine-report --secret-scan`，结果进入机器报告/API（严格只允许脱敏字段）
并为未处置脚本创建高风险 Incident，同时在 Dashboard 机器详情中展示。

## Acceptance conditions

- AC-1: `aiops-secret-scan` 扫描脚本文件，识别带引号/非引号敏感键赋值与常见 token 前缀；输出仅含 path/line/kind/key/severity/fingerprint/counts，绝不含匹配值；跳过注释/环境变量引用/占位符；`--root` / `--inventory` 二选一或组合，退出码 0（无发现）、1（有发现）、2（用法/读取错误），负向控制使用合成 fixture。
- AC-2: `aiops-machine-report --secret-scan` 将脱敏结果写入报告 `secret_scan`/`secret_ok`，综合 `ok` 考虑 secret；上传 API 仅接受允许字段，发现对象含额外字段（例如 value）被 422 拒绝；旧报告兼容；机器 inventory 摘要包含 `secret_ok`/`secret_findings_count`，`/scripts` 返回 `secret_scan`。
- AC-3: `--emit-incidents` 为未被 `security_blocked` 策略覆盖的 secret findings 生成高风险 `ScriptSecretFinding` Incident（稳定 fingerprint，按路径分组，alert 不含值），已 security_blocked 路径不重复建 Incident；重复同步去重。
- AC-4: Dashboard 机器详情展示脱敏 secret findings 与摘要；本机真实脱敏扫描（不输出值）生成报告并上传，确认已知凭据脚本被阻断、如有新发现纳入 Incident；不修改脚本/主机、不读取受保护 secret 文件。
- AC-5: 测试、文档、任务/证据、完整 pytest/文档/Compose/EPE verify 同步；EPE 审批门禁未获批如实记录。

## Scope

- Target entities: `MOD-ORCHESTRATION`, `MOD-INCIDENT`, `MOD-DASHBOARD`, `CONTRACT-INCIDENT-API`, `TASK-010`
- ChangeSet: `CHANGE-010`
- Write scope: `README.md`, `docs/operations.md`, `docs/plans/TASK-010-masked-secret-scan.md`, `docs/plans/implementation/03-contracts/incident-api.md`, `src/aiops/secret_scan.py`, `src/aiops/machine_report.py`, `src/aiops/machines.py`, `dashboard/index.html`, `dashboard/app.js`, `pyproject.toml`, `tests/test_secret_scan.py`, `tests/test_machine_reporting.py`, `tests/test_multi_user_machine.py`, `tests/test_pack_and_dashboard.py`, `engineering/epe.yaml`, `engineering/tasks/TASK-010.*`, `engineering/changesets/CHANGE-010.*`, `engineering/evidence/EVIDENCE-012.yaml`, `engineering/evidence/RUN-*/**`, `engineering/audit/events.jsonl`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`, `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`, `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline, `CONTRACT-INCIDENT-API` v1, `TASK-009` implemented, `AGENTS.md` current, `docs/plans/task-record.md` v2, `engineering/epe.yaml` schema-1

## Design notes (design → code)

- 新模块 `src/aiops/secret_scan.py`：正则只匹配敏感键（password/token/secret/
  api-key/cookie/session 等）赋值为字面量（引号或 shell 风格长度≥阈值），跳过
  注释、`$VAR`/`os.environ`/`process.env`/占位符，并识别常见 token 前缀；
  finding 仅构造 path/line/kind/key/severity/fingerprint，不保留匹配值变量。
- `machine_report` 新增 `--scan-secrets`（兼容命名 `--secret-scan`？实现取
  `--secret-scan`），读取报告涉及脚本路径并附 `secret_scan`；`ok` 合并
  `secret_ok`；`build_audit_incidents` 对未阻断路径按路径生成
  `ScriptSecretFinding`（high，alert 只含 path/findings 元数据）。
- API inventory schema 允许 `secret_scan`/`secret_ok`，严格白名单发现字段
  （拒绝 value/raw 等额外字段）；摘要与 `/scripts` 暴露脱敏结果。
- Dashboard 机器详情显示脱敏 findings JSON；新增模块在 EPE 映射到
  `MOD-ORCHESTRATION`。
- 本机真实运行先用扫描器查看脱敏摘要，再决定是否新增 policy disposition 或
  Incident；绝不打印/入档凭据值。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `MOD-ORCHESTRATION` / scanner | `src/aiops/secret_scan.py`, `pyproject.toml` | `tests/test_secret_scan.py` |
| `MOD-ORCHESTRATION` / report | `src/aiops/machine_report.py` | `tests/test_machine_reporting.py` |
| `MOD-INCIDENT` / API validation | `src/aiops/machines.py` | `tests/test_multi_user_machine.py` |
| `MOD-DASHBOARD` | `dashboard/index.html`, `dashboard/app.js` | `tests/test_pack_and_dashboard.py` |
| 本机扫描 | local report/API artifacts under ignored `data/` | `data/local-secret-scan-*` |
| 文档 | `README.md`, `docs/operations.md`, contract delta | docs link check |

## Baseline / reproduction

Feature baseline at 2026-12-22T12:18:00Z UTC in
`/mnt/data/Projects/Systems/03_aiops` on HEAD `04661e8` (clean worktree).
Known inline credential findings are manually blocked by policy/categories and
incidents, but there is no reusable scanner or masked secret field in machine
reports/APIs. Protected secret files were not read, printed, hashed into
evidence, or committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| Full pytest suite | `.venv/bin/pytest -q -o addopts='' --disable-warnings` (cwd repo root; 2026-12-22T12:27:47Z–12:27:52Z) | passed (exit 0; 87 passed, 2 skipped) | `data/full-pytest-task010.log` |
| Focused tests | `.venv/bin/pytest -q -o addopts='' tests/test_secret_scan.py tests/test_machine_reporting.py tests/test_multi_user_machine.py tests/test_pack_and_dashboard.py --disable-warnings` (2026-12-22T12:27:52Z–12:27:55Z) | passed (exit 0; 24 passed) | `data/focused-task010.log` |
| Real machine scripts | `AIOPS_SCRIPT_MANIFEST=$PWD/data/scripts-manifest.yaml .venv/bin/pytest -q -o addopts='' tests/test_machine_scripts_real.py --disable-warnings` (2026-12-22T12:27:55Z–12:28:05Z) | passed (exit 0; 1 passed) | `data/machine-real-task010.log` |
| Local masked scan | `.venv/bin/python -m aiops.secret_scan --inventory data/local-machine-report.json --output data/local-secret-scan.json` | expected exit 1 (findings); 118 scanned, 4 masked findings (`secret` on 3 panel copies line 33, `api_token` on update script line 6), no values in output | `data/local-secret-scan.json`, `data/local-secret-scan.stdout` |
| Local onboarding + secret scan + incident dedup | local uvicorn on `data/aiops.db`; `aiops.machine_report --secret-scan --upload --emit-incidents` twice (2026-12-22T12:27:30Z–12:27:31Z) | expected exit 1 both runs; uploaded; secret_ok=false/findings=4; machine online; 5 existing Incidents created=0/dedup=5 twice; `/scripts` returns masked scan; no values/token in output | `data/local-onboarding-task010.log`, `data/local-machine-emit-task010-run1.json`, `data/local-machine-emit-task010-run2.json`, `data/local-machine-onboard-task010-state.json`, `data/local-machine-report.json` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . README.md SPEC.md docs/operations.md docs/plans/TASK-005-multi-user-multi-machine.md docs/plans/TASK-006-local-machine-onboarding.md docs/plans/TASK-007-script-audit-incidents.md docs/plans/TASK-008-local-script-dispositions.md docs/plans/TASK-009-machine-script-catalog.md docs/plans/TASK-010-masked-secret-scan.md docs/plans/implementation/08-decisions/ADR-002-multi-user-multi-machine.md docs/plans/implementation/08-decisions/README.md docs/plans/implementation/03-contracts/incident-api.md docs/plans/implementation/03-contracts/action-wrapper.md docs/plans/implementation/README.md migrations/README.md` | passed after final edit (exit 0; see log) | `data/docs-check-task010.log` |
| Compose config / whitespace | `POSTGRES_PASSWORD=x AIOPS_API_TOKEN=y AIOPS_CALLBACK_SECRET=z docker compose -f deploy/docker-compose.yml config`; `git diff --check` | passed (exit 0; no deployment) | recorded in this task record |
| EPE check / verify | `/home/lanshi/.local/bin/epe check --root . --task TASK-010`; `/home/lanshi/.local/bin/epe verify --root . TASK-010` | check blocked only by draft design owner approval (log); verify passed with pytest-suite RUN evidence | `data/epe-check-task010.txt`, `data/epe-verify-task010.txt`, latest `engineering/evidence/RUN-*/evidence.json` |

## Risks / open questions

- 扫描是模式匹配，可能漏报非常规编码/外部密钥引用，也可能对测试字面量误报；结果只作为人工评审线索，不替代密钥轮换/审计。
- 不读取 `linxi-chat-secrets.env`/`notification-callback-secret.txt` 等受保护文件；扫描仅针对纳管脚本文件且只输出脱敏元数据。
