---
schema_version: 1
id: MOD-AI
type: Module
name: "AI diagnosis and policy review"
design_status: approved
implementation_status: implemented
verification_status: passed
implementation:
  - path: src/aiops/ai/adapter.py
  - path: src/aiops/ai/client.py
  - path: src/aiops/ai/policy.py
  - path: src/aiops/ai/schema.py
---

# MOD-AI — AI 分析

调用独立 OpenClaw `ops-agent`，对输入脱敏并限制大小；AI 输出视为非可信
输入，经本地 JSON Schema、Action 白名单和风险/人工审批策略重判后保存。
AI 不具备生产 Shell 或执行域权限。对应契约见
[CONTRACT-AI-ADAPTER](../03-contracts/ai-adapter.md)。

