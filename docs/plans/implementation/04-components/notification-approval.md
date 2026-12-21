---
schema_version: 1
id: COMP-NOTIFICATION-APPROVAL
type: Component
name: "notification-hub approval integration"
design_status: approved
implementation_status: implemented
verification_status: passed
implementation:
  - path: src/aiops/approvals/notification.py
  - path: src/aiops/approvals/callback.py
---

# COMP-NOTIFICATION-APPROVAL — notification-hub 集成方案

Status: approved
Related: `CONTRACT-APPROVAL-CALLBACK`, `MOD-APPROVAL`

## 基线

以 `../06_vps_infra_lanshi-dev/services/notification-hub/` 已跟踪版本为唯一实现基线。它已经支持 `actions`、一次性能力 URL、过期时间、SQLite 操作记录和可选 callback HMAC。平台统一复用该已跟踪版本，不维护工作区副本。

## 交付物

- 平台通知模板和 Incident 字段映射。
- 生成 approval action 的 adapter，绑定 Incident ID、动作 ID、参数摘要和过期时间。
- Incident API 回调端点、HMAC 验证、幂等记录和恢复 workflow 触发器。
- confirm/cancel 到 approve/reject/takeover/close 的语义测试和文档。

## 停止条件

签名密钥来源、身份映射、过期窗口和人工接管责任人未确认时，不接入生产通知。测试使用临时夹具密钥，禁止读取工作区秘密文件。
