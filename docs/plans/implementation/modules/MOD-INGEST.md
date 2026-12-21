---
schema_version: 1
id: MOD-INGEST
type: Module
name: "Event ingestion and normalization"
design_status: approved
implementation_status: implemented
verification_status: passed
implementation:
  - path: src/aiops/ingest.py
---

# MOD-INGEST — 事件接入

负责把 Alertmanager、Zabbix 等不可信 Webhook 载荷规范化为统一 Incident
创建请求，执行大小限制、字段校验、脱敏和稳定 fingerprint 生成。对应架构
职责见 [目标架构](../02-target-architecture.md)；验证见 `tests/test_ingest.py`。

