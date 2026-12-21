---
schema_version: 1
id: COMP-INCIDENT-API
type: Component
name: "Incident API"
design_status: approved
implementation_status: implemented
verification_status: passed
implementation:
  - path: src/aiops/api.py
  - path: src/aiops/service.py
  - path: src/aiops/state_machine.py
---

# COMP-INCIDENT-API — Incident API 实施方案

Status: approved
Related: `CONTRACT-INCIDENT-API`, `MOD-INCIDENT`

## 实施边界

建议把 API、领域状态机、数据库仓储、审批校验、时间线写入和健康检查回调分层。HTTP 层只负责认证、Schema 和请求上下文，状态转移由领域服务统一执行。

## 交付物

- PostgreSQL 初始迁移和索引，包含 fingerprint 唯一约束或等价并发控制。
- Incident、事件、审批的 Pydantic Schema 和 repository。
- 状态转移表、重复事件处理、审批参数摘要校验和幂等请求表。
- OpenAPI 文档、API 单测、数据库集成测试和并发去重测试。

## 完成条件

状态转移覆盖契约中的全部合法路径，非法路径返回稳定错误码。每个变更写时间线，恢复工作流只能使用有效审批。迁移可在空库和已有测试数据上重复执行，备份恢复演练有独立证据。
