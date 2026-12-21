---
schema_version: 1
id: MOD-INCIDENT
type: Module
name: "Incident core and audit"
design_status: approved
implementation_status: implemented
verification_status: passed
implementation:
  - path: src/aiops/api.py
  - path: src/aiops/service.py
  - path: src/aiops/state_machine.py
  - path: src/aiops/models.py
  - path: src/aiops/security.py
---

# MOD-INCIDENT — Incident 核心

维护 Incident 状态机、fingerprint 去重、审批绑定、幂等请求、时间线、审计
查询与指标；是状态和策略的权威来源。对应契约见
[CONTRACT-INCIDENT-API](../03-contracts/incident-api.md)，实现见 `src/aiops/`。

