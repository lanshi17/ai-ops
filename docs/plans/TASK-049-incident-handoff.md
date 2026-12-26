---
schema_version: 1
id: TASK-049
type: feature
name: Incident 人机协作
design_status: reviewed
implementation_status: implemented
verification_status: passed
---

# TASK-049 同一事件内决策与继续排查

Protocol: v2
Tooling: repo-native (client=Codex + dsh-pi 0.18.0, date=2026-12-26)
Type: feature
Tier: T3
Design: reviewed
Implementation: implemented
Verification: passed (local pytest only)
Evidence: unknown

## 场景和验收

[平台规格](../../SPEC.md) REQ-003、AC-20 → MOD-INCIDENT、MOD-DASHBOARD → CHANGE-049。
按仓库约定用 repo-native 记录，BTAE MCP 提供上下文。具体实现与测试由 dsh-pi 编写。

机器报警后沿用平台建单、Worker 分诊和通知。值班员从通知进入同一事件，先看机器、
当前进度和诊断，再决定是否批准。举例来说，Agent 建议重启时，值班员可以要求
“先看最近发布和错误日志，暂不重启”。提示词经原 guidance 接口提交，原待审方案
失效，新结果仍走原策略和审批。批准只针对具体方案，执行保留 Job 与 Wrapper 边界。

- AC-50 待审批时直接呈现动作、风险和批准或拒绝入口。日志和手工关闭退居次要位置。
- AC-51 发送前说明对待审方案的影响。发送后可辨认用户指示、等待状态与新旧诊断。
  自动刷新保留草稿，关闭后不能继续操作。保留审计与诊断原文。
- 以本地模拟事件验证，无生产访问、真实发信或部署。回退范围为本次界面、通知文案与测试增量。
  原有 TASK-047、TASK-048 未提交变更保留。

## 本地检查

工作目录为 /mnt/data/Projects/Systems/03_aiops，时间为 UTC，预期退出码均为 0。

设计复核（Codex，2026-12-26，未获人工批准）：对照 policy.py 的风险复核、
execution.py 的审批替代、lifecycle.py 的参数绑定与 Worker 的重新分诊入口。
展示风险须来自复核后的诊断。审批接口仅返回参数摘要，不能把模型建议参数当作已绑定参数。
提示词不会取消已派发的 Job。现有通知触发点是需要审批或人工介入，自动恢复通知不在本次变更中。

- 2026-12-26T09:11:58Z 至同秒，`/home/lanshi/.local/bin/epe --root . task create --file engineering/tasks/TASK-049.yaml` 和 `/home/lanshi/.local/bin/epe --root . changeset create --file engineering/changesets/CHANGE-049.yaml` 各退出 0，登记成功。
- 2026-12-26T09:12:31Z 至 09:12:47Z，`.venv/bin/python -m pytest -q tests/test_triage_guidance.py tests/test_triage_worker.py tests/test_approval_callback.py tests/test_p0_closed_loop.py` 退出 0，41 项基线检查通过。

| 开始 UTC | 结束 UTC | 命令 | 退出码 | 结果 |
| --- | --- | --- | --- | --- |
| 2026-12-26T09:13:45Z | 2026-12-26T09:13:45Z | `/home/lanshi/.local/bin/epe --root . check --task TASK-049` | 3 | 缺可信审批等，见复查 |
| 2026-12-26T09:26:23Z | 2026-12-26T09:26:33Z | `.venv/bin/python -m pytest -q tests/test_dashboard_browser.py tests/test_pack_and_dashboard.py` | 0 | 初版界面通过 |
| 2026-12-26T09:27:25Z | 2026-12-26T09:27:34Z | `.venv/bin/python -m pytest -q -rs tests/test_dashboard_browser.py` | 0 | 本地 Chromium 通过 |
| 2026-12-26T09:30:47Z | 2026-12-26T09:31:01Z | `.venv/bin/python -m pytest -q -rs tests/test_dashboard_browser.py tests/test_pack_and_dashboard.py tests/test_triage_worker.py` | 1 | 折叠后原断言失败，已改为展开后检查旧卡片 |
| 2026-12-26T09:34:14Z | 2026-12-26T09:35:36Z | `.venv/bin/python -m pytest` | 0 | 242 通过，2 跳过，1 警告 |
| 2026-12-26T09:34:42Z | 2026-12-26T09:34:43Z | `/home/lanshi/.local/bin/epe --root . check --task TASK-049` | 3 | 缺可信审批、图过期、未激活及证据缺失等 |
| 2026-12-26T09:35:09Z | 2026-12-26T09:35:09Z | `/home/lanshi/.local/bin/epe --root . changeset transition CHANGE-049 activate` | 0 | 激活成功 |
| 2026-12-26T09:35:09Z | 2026-12-26T09:35:09Z | `/home/lanshi/.local/bin/epe --root . graph build` | 0 | 图已重建 |
| 2026-12-26T09:35:45Z | 2026-12-26T09:37:11Z | `/home/lanshi/.local/bin/epe --root . verify TASK-049` | 1 | 测试退出 0，但记录在验证期间更新，证据 stale |
| 2026-12-26T09:37:11Z | 2026-12-26T09:37:12Z | `/home/lanshi/.local/bin/epe --root . check --task TASK-049` | 3 | 缺审批，图和证据需刷新，既有测试生成三张范围外截图 |

### 实现和证据

首屏显示机器、状态、风险和诊断摘要。点击“发提示词继续排查”聚焦草稿，
点击“查看待审批方案”定位操作，仍须显式批准。历史审批折叠，旧方案不套用当前风险。
改动涉及 dashboard 事件页、通用审批与升级通知文案、浏览器与分诊测试。
[桌面截图](../../engineering/evidence/TASK-049/desktop.png)、
[手机截图](../../engineering/evidence/TASK-049/mobile.png) 是模拟事件截图裁剪。
[本地测试日志](../../engineering/evidence/TASK-049/pytest.log) 来自 Python 3.14 与 pytest 9.2.0。
本次仅用临时 DSH 0.4.0-alpha.1 运行 dsh-pi，没有更改全局配置。

初始声明遗漏已有浏览器测试自动生成的 data/dashboard-browser-{incident-task013,machine-task013,users-task017}.png。
保留原基线和范围检查结果。可信审批缺失，未完成发布门禁。
复查记录单独保存在 engineering/evidence/TASK-049 下，以免再次改变受检输入。
