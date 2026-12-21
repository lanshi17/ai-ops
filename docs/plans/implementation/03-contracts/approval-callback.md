# CONTRACT-APPROVAL-CALLBACK — 人工审批回调契约

Contract version: v1
Status: approved
Related: `SPEC-001`, `MOD-APPROVAL`

## 通知载荷

通知包含 Incident ID、告警名称、目标、等级、确定性修复结果、AI 摘要、推荐动作、风险等级和处理链接。动作链接只表达待处理的能力，不代表已经批准。

## 回调载荷

```json
{
  "incident_id": "INC-2026-000001",
  "action_id": "approval-action-id",
  "decision": "approve",
  "approved_action": "service.restart",
  "approved_params_hash": "sha256:...",
  "operator": "human-id",
  "occurred_at": "2026-12-21T07:10:00Z"
}
```

现有 notification-hub 的 `actions` confirm/cancel 映射为平台内部的确认或取消能力。approve/reject/takeover/close 的完整语义由 Incident API 根据动作上下文决定，不能由 URL 参数直接决定。

## 认证和幂等

回调使用 HMAC-SHA256 签名、时间窗口、一次性 action 记录和过期时间。Incident API 先验证签名、身份、action_id、过期时间、Incident 状态和参数摘要，再更新状态或启动恢复工作流。相同回调重复到达时返回原处理结果，不能重复执行 Action。

## 验证要求

覆盖有效签名、错误签名、过期、重放、未知 action_id、参数摘要不一致、越权 decision、重复回调和人工接管。测试不得读取或提交真实 callback secret。
