---
schema_version: 1
id: TASK-013
type: Task
name: "Dashboard browser E2E coverage for machine catalog and incident disposition"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# TASK-013 — Dashboard 机器目录与 Incident 处置浏览器 E2E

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
Evidence refs: latest `engineering/evidence/EVIDENCE-015.yaml`
Supersedes: none
Superseded by: none

## Objective

用真实无头 Chromium 验证 Dashboard 统一管理闭环：临时 API/SQLite + 合成机器
报告/Incident + operator 用户 Token，驱动登录、机器详情（脚本/runtime/脱敏凭据/
不可读重复组/Action 目录）、脚本筛选、Incident alert 载荷、确认告警与必填说明
人工关闭，并断言 API 状态/操作者/备注/时间线；同时做本机真实数据只读浏览器
冒烟（118 脚本、21 Actions、4 脱敏发现、5 既有 Incident 的 alert/操作按钮，
不点击处置，不改真实数据）。

## Acceptance conditions

- AC-1: `tests/test_dashboard_browser.py` 可独立运行并在缺少 Playwright/Chromium 时跳过；使用临时 DB 与临时 manifest，不读取真实主机路径/密钥；启动/回收 uvicorn 进程。
- AC-2: E2E 用 operator 用户 Token 登录 Dashboard，验证机器列表摘要、机器详情 3 条脚本/1 个 Action/runtime/secret/unreadable+duplicate notes、status 筛选、Incident alert 载荷与操作按钮；通过对话框输入备注完成确认与人工关闭，API 断言 CLOSED/manual_close/operator/note/alert_acknowledged/incident_closed_manually，无 console error。
- AC-3: 本机真实 `data/aiops.db` 只读浏览器冒烟：机器详情显示 118 脚本、21 Actions、runtime missing path、4 脱敏发现（无 value 字段）、send_sms root_owned_dependency 与 unreviewed_paths 空；Incident alert 显示 script-audit 信息且三个操作按钮存在；不点击 ack/close，不改真实 Incident；保存 JSON 与截图 artifact。
- AC-4: 文档补充可选浏览器依赖/运行方式与跳过语义；完整 pytest（browser 不可用时 skip，显式环境通过）、文档链接、Compose、EPE verify 记录并提交；审批缺失如实记录。

## Scope

- Target entities: `MOD-DASHBOARD`, `MOD-INCIDENT`, `TASK-013`
- ChangeSet: `CHANGE-013`
- Write scope: `README.md`, `docs/operations.md`, `docs/plans/TASK-013-dashboard-browser-e2e.md`, `pyproject.toml`, `tests/test_dashboard_browser.py`, `engineering/tasks/TASK-013.*`, `engineering/changesets/CHANGE-013.*`, `engineering/evidence/EVIDENCE-015.yaml`, `engineering/evidence/RUN-*/**`, `engineering/audit/events.jsonl`, `data/**`
- Protected paths: `linxi-chat-secrets.env`, `notification-callback-secret.txt`, `**/.env`, `**/.env.local`, `**/.env.*.local`, `**/config/channels.yaml`, `**/certs/**`, `**/nginx/ssl/**`, `~/.ssh/**`
- Dependencies: `SPEC-001` approved baseline, `ARCH-001` approved baseline, `TASK-012` implemented, `AGENTS.md` current, `docs/plans/task-record.md` v2, `engineering/epe.yaml` schema-1

## Design notes (design → code)

- 测试使用 `pytest.importorskip("playwright.sync_api")` 与 launch 异常 skip；
  `monkeypatch` 将 `TMPDIR`/`tempfile.tempdir` 指向 tmp_path，避免只读宿主缓存。
- 服务子进程使用临时 SQLite DB、临时 manifest、测试 Token 与本地 allowlist，
  `httpx.Client(base_url=...)` 调用 API；测试结束回收 uvicorn 并删除临时文件。
- 浏览器以 operator 用户 Token 登录（验证用户 Token 自动绑定操作者），所有
  对话框（确认备注/人工关闭说明）由 `page.once("dialog", accept)` 提供；截图
  写入 gitignored `data/`。
- 本机只读冒烟脚本独立于测试，不点击 ack/manual close；记录机器 offline 状态
  （heartbeat 超过 300s 窗口）属预期。
- `pyproject.toml` 增加可选 `browser` extra；默认测试在 Chromium 不可用时
  skip，不阻塞便携 CI。

## Trace table (code → design)

| Entity | Implementation | Verification |
| --- | --- | --- |
| `MOD-DASHBOARD` / E2E | `tests/test_dashboard_browser.py` | browser pytest + screenshots |
| `MOD-INCIDENT` / UI→API | existing `/ack` `/resolve` + browser assertions | `data/browser-task013.log` |
| 本机只读冒烟 | local API browser smoke | `data/local-dashboard-browser-task013.json` |
| 文档/依赖 | `README.md`, `docs/operations.md`, `pyproject.toml` | docs link check |

## Baseline / reproduction

Feature baseline at 2026-12-22T12:48:00Z UTC in
`/mnt/data/Projects/Systems/03_aiops` on HEAD `9a24386` (clean worktree).
Dashboard has static/Node gate coverage for new views but no real browser E2E
for machine detail, secret/unreadable/duplicate panels, or ack/manual-close
interactions; previous browser harness was only an untracked data script.
Protected secret files were not read, printed, hashed into evidence, or
committed.

## Verification

| Check | Command | Result | Evidence |
| --- | --- | --- | --- |
| Full pytest suite (portable default) | `.venv/bin/pytest -q -o addopts='' --disable-warnings` (cwd repo root; 2026-12-22T12:54:15Z–12:54:21Z) | passed (exit 0; 89 passed, 3 skipped; browser test skipped without Chromium cache env) | `data/full-pytest-task013.log` |
| Focused browser + dashboard tests | `PLAYWRIGHT_BROWSERS_PATH=... .venv/bin/pytest -q -o addopts='' tests/test_pack_and_dashboard.py tests/test_dashboard_browser.py --disable-warnings` (2026-12-22T12:54:21Z–12:54:25Z) | passed (exit 0; 7 passed; Chromium E2E real login/filter/ack/manual-close/API assertions) | `data/focused-task013.log` |
| Real machine scripts | `AIOPS_SCRIPT_MANIFEST=$PWD/data/scripts-manifest.yaml .venv/bin/pytest -q -o addopts='' tests/test_machine_scripts_real.py --disable-warnings` (2026-12-22T12:54:25Z–12:54:46Z) | passed (exit 0; 1 passed) | `data/machine-real-task013.log` |
| Local real-data read-only browser smoke | local API on `data/aiops.db` + `data/machines.yaml`; headless Chromium views machine detail (118 scripts/21 actions/runtime/secret/unreadable notes) and script-audit Incident alert/actions without clicking disposition | passed (`ok=true`; no console errors; machine shown offline because heartbeat exceeded 300s window; scripts/actions/findings/buttons asserted) | `data/local-dashboard-browser-task013.json`, `data/dashboard-browser-local-machine-task013.png`, `data/dashboard-browser-local-incident-task013.png` |
| Docs links/paths | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py --root . README.md SPEC.md docs/operations.md docs/plans/TASK-005-multi-user-multi-machine.md docs/plans/TASK-006-local-machine-onboarding.md docs/plans/TASK-007-script-audit-incidents.md docs/plans/TASK-008-local-script-dispositions.md docs/plans/TASK-009-machine-script-catalog.md docs/plans/TASK-010-masked-secret-scan.md docs/plans/TASK-011-incident-dashboard-disposition.md docs/plans/TASK-012-unreadable-duplicate-dispositions.md docs/plans/TASK-013-dashboard-browser-e2e.md docs/plans/implementation/08-decisions/ADR-002-multi-user-multi-machine.md docs/plans/implementation/08-decisions/README.md docs/plans/implementation/03-contracts/incident-api.md docs/plans/implementation/03-contracts/action-wrapper.md docs/plans/implementation/README.md migrations/README.md` | passed after final edit (exit 0; see log) | `data/docs-check-task013.log` |
| Compose config / whitespace | `POSTGRES_PASSWORD=x AIOPS_API_TOKEN=y AIOPS_CALLBACK_SECRET=z docker compose -f deploy/docker-compose.yml config`; `git diff --check` | passed (exit 0; no deployment) | recorded in this task record |
| EPE check / verify | `/home/lanshi/.local/bin/epe check --root . --task TASK-013`; `/home/lanshi/.local/bin/epe verify --root . TASK-013` | check blocked only by draft design owner approval (log); verify passed with pytest-suite RUN evidence | `data/epe-check-task013.txt`, `data/epe-verify-task013.txt`, latest `engineering/evidence/RUN-*/evidence.json` |

## Risks / open questions

- 浏览器测试依赖可选 Playwright/Chromium；不可用时自动 skip，显式运行需安装 Chromium 并配置可写 TMPDIR/浏览器缓存路径。
- 本机只读浏览器冒烟不点击确认/关闭，5 个真实 Incident 保持 RECEIVED，等待仓库所有者处置。
