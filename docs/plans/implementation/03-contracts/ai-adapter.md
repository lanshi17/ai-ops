# CONTRACT-AI-ADAPTER — OpenClaw Adapter 契约

Contract version: v1
Status: approved
Related: `SPEC-001`, `MOD-AI`

## 输入

Adapter 组装 `incident_id`、`source`、`service`、`target`、`alert`、`severity`、脱敏后的 `logs`、`metrics` 和 `remediation_result`。输入需要限制大小、字段集合和敏感数据范围。

## 输出

```json
{
  "incident_id": "INC-2026-000001",
  "diagnosis": "summary",
  "confidence": 0.82,
  "recommendation": "recommended next step",
  "proposed_action": "service.restart",
  "risk_level": "medium",
  "require_human": true,
  "evidence": [{"kind": "log", "ref": "redacted-ref"}],
  "reasoning_summary": "short summary"
}
```

所有字段经本地 JSON Schema 校验。`proposed_action` 必须命中 Action 注册表，`risk_level` 和 `require_human` 由本地策略重新计算。AI 返回的高权限动作、未知字段、无法解析的 JSON 和超过大小限制的内容都必须拒绝。

## 权限边界

OpenClaw Agent 只能读取允许的日志、指标、历史事件和状态。Adapter 不给 Agent 生产 Shell、任意 Kubernetes、任意 Docker 或配置写权限。Agent 凭证、Agent ID 和调用地址由部署配置提供，不能由模型输出覆盖。

## 验证要求

使用固定响应夹具验证成功解析、Schema 拒绝、风险升级、超时、空响应和服务端错误。测试要证明 AI 返回 `low` 风险也不能绕过本地白名单和 Incident 状态检查。
