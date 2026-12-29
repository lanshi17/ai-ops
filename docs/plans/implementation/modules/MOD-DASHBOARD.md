---
schema_version: 1
id: MOD-DASHBOARD
type: Module
name: "Incident Dashboard"
design_status: approved
implementation_status: implemented
verification_status: passed
implementation:
  - path: src/aiops/api.py
extensions:
  assets:
    - dashboard/index.html
    - dashboard/app.js
    - dashboard/styles.css
---

# MOD-DASHBOARD — 管理视图

由 Incident API 托管轻量静态 Dashboard，提供故障事件中心、时间线、审批
卡片与审计查询；前端不直接访问数据库或 StackStorm 内部状态，已拒绝或过期
动作不显示为可执行。对应组件方案见
[Dashboard 实施方案](../04-components/dashboard.md)。
用户、任务、页面入口与验收条件见 [Dashboard 用户故事](../../../USER_STORIES.md)。
