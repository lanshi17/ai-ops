---
schema_version: 1
id: TASK-050
type: feature
name: 飞书同一事件多轮协作与自动处置回执
design_status: reviewed
implementation_status: implemented
verification_status: passed
---

# TASK-050 飞书同一事件多轮协作与自动处置回执

Protocol: v2
Tooling: repo-native (client=Codex + dsh-pi 0.18.0, date=2026-12-26)
Type: feature
Tier: T3
Design: reviewed
Implementation: implemented
Verification: passed (local pytest only)
Evidence: unknown

[平台规格](../../SPEC.md) REQ-020、REQ-022、REQ-038、REQ-039 → MOD-INCIDENT → CHANGE-050。
具体编码与测试交给 dsh-pi。保留原有未提交变更。仅运行本地模拟，不发送真实消息。

- AC-52 受信飞书群 @机器人 INC-编号 提示词，后续可在已关联话题内 @ 追问。校验来源、用户、群、重复投递和终态。提示词只走 guidance，明确旧审批失效。审批仍走有绑定的原卡片。
- AC-53 同一事件最近几轮脱敏提示与诊断进入 dsh-pi。新指示到达后丢弃旧轮迟到的诊断。禁止把消息当成执行授权。
- AC-54 自动及审批后执行的事件在确认关闭时反馈。明确区分实际健康证据和仅动作成功。发送失败可重试且不得重复派发修复。沿用现有通知路由，飞书卡片模式发回运维群。
- 回退仅撤销本次增量。无生产部署或密钥操作。测试输出包含既有三张浏览器截图。

设计复核（Codex，2026-12-26）。现有飞书消息回执支持群与事件关联，审批已绑定动作与参数。
分诊 Worker 的 Job 完成路径与 AI 诊断分开，Job 服务可能在缺少健康检查时填充默认结果。
因此以真实健康数据限定恢复文案。保留旧调用方兼容性，先更新 API 再更新 Worker。

## 本地执行记录

cwd /mnt/data/Projects/Systems/03_aiops，时间 UTC，预期退出码均为 0。
2026-12-26T10:21:45Z 至 10:21:46Z 以下登记命令各退出 0。

- `/home/lanshi/.local/bin/epe --root . task create --file engineering/tasks/TASK-050.yaml`
- `/home/lanshi/.local/bin/epe --root . changeset create --file engineering/changesets/CHANGE-050.yaml`
- `/home/lanshi/.local/bin/epe --root . changeset transition CHANGE-050 activate`

### 话题关联补充设计

飞书消息回执只包含入站消息。为了直接回复机器通知卡片，Worker 发送成功后使用
service_token 向原 Incident 路由附加群和出站消息 ID，仅允许配置的审批群。
复用 FeishuMessageReceipt，重复绑定幂等，禁止覆盖。绑定失败不能重发已送达的卡片，
可改为在群内另发含明确编号的提示。对话关联不等于授权，仍检查发送人和事件来源。

| 开始 UTC | 结束 UTC | 命令 | 退出码 | 结果 |
| --- | --- | --- | --- | --- |
| 2026-12-26T10:38:55Z | 2026-12-26T10:39:15Z | `.venv/bin/python -m pytest tests/test_incident_conversation.py tests/test_triage_guidance.py tests/test_triage_worker.py tests/test_feishu_cards.py tests/test_feishu_events.py` | 0 | 51 项通过 |
| 2026-12-26T10:42:09Z | 2026-12-26T10:42:31Z | `.venv/bin/python -m pytest tests/test_recovery_feedback.py tests/test_incident_conversation.py tests/test_triage_worker.py tests/test_feishu_events.py tests/test_feishu_cards.py` | 0 | 63 项通过 |
| 2026-12-26T10:48:29Z | 2026-12-26T10:48:50Z | `.venv/bin/python -m pytest tests/test_feishu_events.py tests/test_feishu_cards.py tests/test_recovery_feedback.py` | 1 | 新增测试在关闭本地存储后读取，已修正 |
| 2026-12-26T10:49:15Z | 2026-12-26T10:49:24Z | `.venv/bin/python -m pytest tests/test_feishu_cards.py tests/test_recovery_feedback.py` | 1 | 新用例读已关闭存储、误期望双发，均已修正 |
| 2026-12-26T10:49:56Z | 2026-12-26T10:49:56Z | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py SPEC.md docs/operations.md docs/plans/TASK-050-feishu-incident-conversation.md` | 0 | 三份文档路径检查通过 |
| 2026-12-26T10:50:39Z | 2026-12-26T10:50:48Z | `.venv/bin/python -m pytest tests/test_feishu_cards.py tests/test_recovery_feedback.py` | 0 | 25 项通过，含飞书追问、旧卡拒绝、新卡批准与健康检查回执 |
| 2026-12-26T10:51:00Z | 2026-12-26T10:52:36Z | `.venv/bin/python -m pytest -rs` | 1 | 273 通过、2 跳过，旧适配器将空轮次视作额外模型字段，需修正 |

### 验证范围

使用本地 SQLite、模拟飞书客户端、模拟模型和 Wrapper，真实 Incident API、Worker 与 Job 生命周期。
模拟测试使用独立目录，未访问真实脚本或生产数据库。旧版适配器无需接收未提供的轮次，
HTTP 客户端显式补齐首次空轮次。服务端核对后才做模型输出校验。

| 开始 UTC | 结束 UTC | 命令 | 退出码 | 结果 |
| --- | --- | --- | --- | --- |
| 2026-12-26T10:57:03Z | 2026-12-26T10:58:41Z | `.venv/bin/python -m pytest -rs` | 0 | 276 通过，真实机器和 PostgreSQL 用例跳过，1 项警告 |

[测试日志](../../engineering/evidence/TASK-050/pytest.log) 来自本地 Python 3.14。
复查结果单独记录在 engineering/evidence/TASK-050 下，不将本地验证当作上线审批。
