---
schema_version: 1
id: COMP-STACKSTORM-PACK
type: Component
name: "StackStorm AIOps pack"
design_status: approved
implementation_status: implemented
verification_status: passed
implementation:
  - path: src/aiops/action_wrapper/wrapper.py
  - path: src/aiops/action_wrapper/registry.py
extensions:
  pack_paths:
    - stackstorm/packs/aiops
    - stackstorm/packs/ops_ai
---

# COMP-STACKSTORM-PACK — StackStorm Pack 实施方案

Status: approved
Related: `CONTRACT-ACTION-WRAPPER`, `MOD-ORCHESTRATION`

## 实施边界

Pack 负责 Webhook sensor、事件规范化 Rule、确定性修复 workflow、健康检查 workflow、AI 分析 Action 和审批恢复 workflow。长时间等待人工时结束当前 workflow，回调只创建新的恢复 workflow。

## 建议目录

```text
<platform-root>/stackstorm/packs/aiops/
  sensors/
  rules/
  actions/
  workflows/
  schemas/
  tests/
```

具体平台代码目录必须通过 ADR-001 确认后再创建。Action 只调用注册过的 Wrapper，workflow 通过 Incident API 读取状态，不在 workflow 参数里保存秘密。

## 测试与门禁

使用本地夹具测试 Alertmanager/Zabbix 事件规范化、状态分支、重试和恢复。使用故障夹具证明危险 Action 在未审批、参数摘要变化和重复回调时被拒绝。StackStorm 依赖服务的集成测试需要标明本地运行或 CI 强制。
