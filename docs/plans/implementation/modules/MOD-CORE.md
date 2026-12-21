---
schema_version: 1
id: MOD-CORE
type: Module
name: "Shared platform core"
design_status: approved
implementation_status: implemented
verification_status: passed
implementation:
  - path: src/aiops/config.py
  - path: src/aiops/errors.py
  - path: src/aiops/security.py
  - path: src/aiops/schemas.py
  - path: src/aiops/models.py
  - path: src/aiops/db.py
  - path: src/aiops/state_machine.py
  - path: src/aiops/metrics.py
  - path: src/aiops/migrate.py
---

# MOD-CORE — 共享核心

提供配置读取、稳定错误码、脱敏/摘要/签名安全工具、公共 Schema、数据库
基座、Incident 状态机与指标等共享能力，供其他模块单向依赖，避免模块间
循环依赖。

