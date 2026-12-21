# CONTRACT-INCIDENT-API — Incident API 契约

Contract version: v1
Status: approved
Related: `SPEC-001`, `MOD-INCIDENT`

## 资源模型

`incidents` 保存当前状态和摘要。`incident_events` 保存不可变的阶段记录。`incident_approvals` 保存具体动作、参数摘要、决定、操作者和过期时间。外部使用统一 `incident_id`，内部数据库主键不能替代它。

## 接口

| 方法 | 路径 | 用途 | 幂等键 |
| --- | --- | --- | --- |
| POST | `/api/v1/incidents` | 创建或按 fingerprint 去重 | `source + fingerprint` |
| GET | `/api/v1/incidents` | 查询 Incident 列表 | 无 |
| GET | `/api/v1/incidents/{id}` | 查询详情和当前状态 | 无 |
| POST | `/api/v1/incidents/{id}/ack` | 确认告警 | `request_id` |
| POST | `/api/v1/incidents/{id}/approve` | 批准具体动作和参数摘要 | `approval_id` |
| POST | `/api/v1/incidents/{id}/reject` | 拒绝建议 | `approval_id` |
| POST | `/api/v1/incidents/{id}/resolve` | 记录恢复或人工关闭 | `request_id` |
| GET | `/api/v1/incidents/{id}/timeline` | 查询事件时间线 | 无 |
| GET | `/api/v1/incidents/{id}/approvals` | 查询审批记录 | 无 |

## 创建请求最小字段

```json
{
  "source": "alertmanager",
  "service": "example-service",
  "target": "host-or-workload",
  "severity": "high",
  "fingerprint": "stable-alert-fingerprint",
  "alert": {},
  "occurred_at": "2026-12-21T07:00:00Z"
}
```

服务端补充 `incident_id`、`status`、`created_at`、`updated_at` 和去重计数。客户端不能直接写入 `CLOSED`、`ESCALATED` 等受保护状态。

## 状态规则

`RECEIVED` 进入 `REMEDIATING`，确定性修复后进入 `VERIFYING`。健康检查成功进入 `CLOSED`。修复失败进入 `AI_ANALYZING`，低风险建议经过本地复核后可回到 `REMEDIATING`，中高风险进入 `AWAITING_HUMAN`。审批后创建恢复工作流，失败或超时进入 `FAILED` 或 `ESCALATED`。重复或抑制事件进入 `SUPPRESSED`。

## 错误和认证

错误统一返回 `code`、`message`、`request_id` 和可选 `details`。身份认证、审批过期、参数摘要不一致、状态冲突和重复回调必须有稳定错误码。服务端拒绝未知字段和越权状态转移，日志不得记录密钥或完整敏感载荷。

## 验证要求

- 相同 fingerprint 的并发创建只产生一个可执行 Incident。
- 已关闭 Incident 的危险动作请求被拒绝。
- 审批参数摘要不一致时不能恢复工作流。
- 重复回调返回幂等结果且不重复执行 Action。
- 每次状态变化都有时间线事件和操作者来源。
