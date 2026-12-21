---
schema_version: 1
id: MOD-APPROVAL
type: Module
name: "Human approval and signed callback"
design_status: approved
implementation_status: implemented
verification_status: passed
implementation:
  - path: src/aiops/approvals/notification.py
  - path: src/aiops/approvals/callback.py
  - path: src/aiops/service.py
---

# MOD-APPROVAL — 人工审批

复用已跟踪 notification-hub 发送审批通知并绑定 action id；回调路径校验
HMAC-SHA256 签名、时间窗、过期、Incident 状态、动作与参数摘要，再执行
approve/reject/takeover/close 映射并保持幂等。对应契约见
[CONTRACT-APPROVAL-CALLBACK](../03-contracts/approval-callback.md)。

