---
schema_version: 1
id: TASK-004
type: Task
name: "Machine-local script management and real-machine verification"
design_status: draft
implementation_status: implemented
verification_status: passed
---

# TASK-004 — Machine-local script management and real-machine verification

Owner: dsh-pi
Protocol: v2
Type: feature
Tier: T2
Tooling: repo-native (client=DeepSeek Harness dsh-pi, date=2026-12-22)
Risk: medium
Design status: draft (approval pending: repository owner instruction requested implementation; signed design approval not recorded)
Implementation: implemented
Verification: passed (local checks recorded below; EPE check blocked pending credible design approval)
Evidence: unknown (recorded; validity not self-certified)
Evidence refs: EVIDENCE-006, latest EPE RUN evidence in `engineering/evidence/RUN-*/evidence.json`
Supersedes: none
Superseded by: none

## Objective

在本机真实环境中盘点散落的运维脚本，并通过 Action Wrapper 的外部脚本清单把它们纳入统一管理（不复制、不重写脚本；统一 JSON 契约、固定 argv、完整性校验与幂等），同时提供只读盘点/完整性核验工具，并用本机真实脚本执行端到端测试与负向控制。

## Acceptance conditions

- AC-1: Action Wrapper 支持机器本地脚本清单 `AIOPS_SCRIPT_MANIFEST`，可覆盖内置脚本 Action 的路径/SHA-256 元数据并注册带封闭 Schema 与固定 argv 映射的自定义 Action；脚本缺失、哈希漂移、非法清单参数均按契约返回错误，且不执行脚本。
- AC-2: 只读脚本盘点 CLI `python -m aiops.script_inventory` 扫描本机散落脚本目录，输出 managed/unmanaged/duplicate/drift/missing 分类与 manifest 核验结果；一致性退出 0，漂移/缺失退出 1，用法或清单错误退出 2，并有负向控制测试。
- AC-3: 本机真实测试通过 Action Wrapper 调用实际脚本：`notify.sh`（本地通知 stub 接收真实 HTTP 请求并验证幂等）、`upgrade-mihomo.sh --check-only`（成功）、`network-autofix.sh --check` 与 `update-mihomo-stack.sh --check`（真实非零/健康结果按契约返回）；高危脚本仅验证注册/禁用路径，不执行副作用。
- AC-4: 文档、任务记录、证据与测试覆盖同步更新，文档链接/路径检查与完整 pytest 套件通过。

## Scope

- Target entities: `MOD-ORCHESTRATION`, `CONTRACT-ACTION-WRAPPER`, `MOD-CORE`, `TASK-004`
- ChangeSet: `CHANGE-004`
- Write scope: `pyproject.toml`, `README.md`, `docs/operations.md`, `docs/plans/TASK-004-machine-script-management.md`, `deploy/scripts.manifest.example.yaml`, `src/aiops/config.py`, `src/aiops/action_wrapper/__init__.py`, `src/aiops/action_wrapper/registry.py`, `src/aiops/action_wrapper/script_manifest.py`, `src/aiops/script_inventory.py`, `tests/test_script_management.py`, `tests/test_machine_scripts_real.py`, `engineering/tasks/TASK-004.yaml`, `engineering/tasks/TASK-004.json`, `engineering/changesets/CHANGE-004.yaml`, `engineering/changesets/CHANGE-004.json`, `engineering/changesets/CHANGE-004.baseline.json`, `engineering/evidence/EVIDENCE-006.yaml`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`, `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`, `**/certs/**`, `**/nginx/ssl/**`
- Dependencies: `SPEC-001` (approved), `CONTRACT-ACTION-WRAPPER` v1, `MOD-ORCHESTRATION` implemented, `AGENTS.md` current, `docs/plans/task-record.md` v2, `engineering/epe.yaml` schema-1

## Design notes (design → code)

- 既有脚本保持原位与原文；机器本地清单与会话/主机路径相关，放在被 gitignore 的 `data/scripts-manifest.yaml`，仓库提供无主机路径的模板 `deploy/scripts.manifest.example.yaml`。
- 清单支持 `${VAR}`/`${VAR:-default}`/`~` 展开、逻辑 `reference`/`source`/`category`、可选 `sha256`、元数据覆盖；内置脚本 Action 只允许路径/SHA-256/元数据覆盖，保留既有 Schema 与固定 argv；自定义 Action 必须提供封闭 JSON Schema 与 `argv` 映射（literal、`{param}`、`{param,flag}`、`{when,flag}`），执行前由 Wrapper 校验目标/参数/元字符/超时/幂等。
- 自定义/覆盖脚本执行前核对清单 SHA-256，不匹配返回 `SCRIPT_INTEGRITY_ERROR`（exit 6）；`AIOPS_PROD_SCRIPTS_ENABLED=false` 返回 `FORBIDDEN_ACTION`（exit 4），用于高危脚本安全验证。
- 盘点器只读扫描、跳过 `.git`/依赖/缓存/测试目录与符号链接，按 SHA-256 聚合重复副本，记录不可读文件；默认退出语义与 Manifest 核验一致。
- 真实测试只在 `AIOPS_SCRIPT_MANIFEST` 显式设置时运行（默认跳过），避免便携 CI 依赖本机路径；实际脚本在公司/宿主路径保持不变。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `MOD-ORCHESTRATION` | `src/aiops/action_wrapper/script_manifest.py`, `src/aiops/action_wrapper/registry.py` | `tests/test_script_management.py`, `tests/test_machine_scripts_real.py` |
| `CONTRACT-ACTION-WRAPPER` | 统一 JSON 契约复用 `wrapper.py`；清单 Action 固定 argv、Schema 校验、SHA-256 完整性 | `tests/test_script_management.py` |
| `MOD-CORE` | `src/aiops/config.py`（`AIOPS_SCRIPT_MANIFEST`） | `tests/test_script_management.py`, `tests/test_machine_scripts_real.py` |
| Inventory CLI | `src/aiops/script_inventory.py` | `tests/test_script_management.py`, 本机真实盘点命令 |
| 本机纳管清单 | `deploy/scripts.manifest.example.yaml` 模板；运行时 `data/scripts-manifest.yaml`（未入库） | 本机真实盘点与 pytest |

## Baseline / reproduction

Feature baseline recorded at 2026-12-22T03:12:00Z UTC in
`/mnt/data/Projects/Systems/03_aiops` (HEAD `97f893a`, clean worktree).
Pre-change repository had only built-in script actions pointing at the
`<AIOPS_REPOSITORY_ROOT>` scripts subdirectory; the 03_aiops workspace has no
scripts subdirectory and no manifest/inventory support. Previous TASK-003 tests used
temporary fake scripts; this task records real machine script inventory and
execution. Protected secret files were not read, printed, hashed into evidence,
or committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| Unit/contract tests for manifest and inventory | `.venv/bin/pytest -q tests/test_script_management.py tests/test_action_wrapper.py` (cwd repo root) | passed (exit 0; 12 passed) | recorded in this task record |
| Full pytest suite | `.venv/bin/pytest -o addopts='' -q` (cwd repo root) | passed (exit 0; 60 passed, 2 skipped) | `data/full-pytest-final.log`, EPE verify |
| Real machine Action Wrapper test | `AIOPS_SCRIPT_MANIFEST=/mnt/data/Projects/Systems/03_aiops/data/scripts-manifest.yaml .venv/bin/pytest -q tests/test_machine_scripts_real.py` (cwd repo root; 2026-12-22T03:44:44Z–03:44:49Z) | passed (exit 0; 1 passed) | `data/machine-real-test.log`, `engineering/evidence/EVIDENCE-006.yaml` |
| Real machine inventory/verify | `.venv/bin/python -m aiops.script_inventory --manifest data/scripts-manifest.yaml --root ... --output data/machine-scripts-inventory.json` | passed (exit 0; manifest 7/7 ok; scanned 109, managed 7, duplicate 15 in 9 groups, unmanaged 87, unreadable 1) | `data/machine-scripts-inventory.json` |
| Real CLI list/execute | `AIOPS_SCRIPT_MANIFEST=... .venv/bin/python -m aiops.action_wrapper --list-actions`; stdin execute `mihomo.upgrade check_only=true` and `network.status` | passed (list exit 0, 15 actions; mihomo check exit 0 success; network check exit 6 `SCRIPT_FAILED` with script exit 1 / ISSUES) | `data/real-list-actions.json`, `data/real-cli-mihomo-check.json`, `data/real-cli-network-status.json` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . README.md docs/operations.md docs/plans/TASK-004-machine-script-management.md` | passed (exit 0; checked 3 files, 0 problems) | `data/docs-check-final.log` |
| EPE check | `/home/lanshi/.local/bin/epe check --root . --task TASK-004` | blocked (exit 1; EPE-GATE-APPROVAL + EPE-GATE-DESIGN: medium 风险任务缺少可信设计审批) | `data/epe-check-task004.txt` |
| EPE verify | `/home/lanshi/.local/bin/epe verify --root . TASK-004` | passed (exit 0; pytest-suite policy executed, RUN evidence generated) | latest `engineering/evidence/RUN-*/evidence.json` |

## Risks / open questions

- 设计批准记录缺失：本任务由仓库所有者指令启动实现；未伪造 `approved` 或签名，EPE 设计门禁可能因缺少人工批准而阻断任务完成。
- 真实测试使用本机 `data/scripts-manifest.yaml`（未入库）；其他部署主机需按模板生成本机清单并填写脚本 SHA-256。
- 高危脚本 `deploy.sh`、`init-certbot.sh`、`ufw-cloudflare.sh` 仅完成注册、参数校验与禁用开关验证，未执行任何网络/容器/防火墙/证书副作用；真实执行仍需授权与演练。
- 本机非 root 环境执行 `upgrade-mihomo.sh --check-only` 时 `sudo` 子命令打印 no-new-privileges 警告到 stderr，但脚本按只读语义退出 0，Wrapper 记录 stderr 摘要并返回成功。
- 盘点范围包含 `/usr/local/bin` 等通用目录，87 个未纳管候选中含生物信息/开发工具脚本；需人工筛选后决定是否登记，避免把非运维脚本纳入执行面。
