---
schema_version: 1
id: COMP-OPENCLAW-ADAPTER
type: Component
name: "OpenClaw Adapter"
design_status: approved
implementation_status: implemented
verification_status: passed
implementation:
  - path: src/aiops/ai/adapter.py
  - path: src/aiops/ai/client.py
  - path: src/aiops/ai/policy.py
---

# COMP-OPENCLAW-ADAPTER — OpenClaw Adapter 实施方案

Status: approved
Related: `CONTRACT-AI-ADAPTER`, `MOD-AI`

## 实施边界

Adapter 作为 StackStorm 可调用的独立 Python Action，负责读取 Incident 上下文、脱敏、调用 OpenClaw、限制响应大小、解析 JSON、执行 Schema 和策略复核，并把结果写回 Incident API。

## 依赖确认

在实现前记录当前 OpenClaw 版本、调用路径、Agent ID、认证方式、超时、重试和响应结构。未完成确认前不把 `/v1/responses` 写成已验证事实。

## 测试与门禁

固定夹具覆盖合法响应、非法 JSON、Schema 缺失字段、未知 Action、高风险建议、超时、上游 5xx、敏感数据脱敏和本地风险重判。Adapter 没有执行主机命令的测试替身或凭证。
