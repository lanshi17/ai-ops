---
schema_version: 1
id: COMP-INCIDENT-DASHBOARD
type: Component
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

# COMP-INCIDENT-DASHBOARD — Incident Dashboard 实施方案

Status: approved
Related: `CONTRACT-INCIDENT-API`, `MOD-DASHBOARD`

## 首期范围

Dashboard 只做 Incident 列表和详情、状态时间线、审批状态、AI 摘要、执行结果、审计查询和链接到 StackStorm 管理界面。写操作统一调用 Incident API，前端不直接访问数据库或 StackStorm 内部状态。

## 交付物

- 只读列表和详情页面，支持 service、severity、status、时间范围和 fingerprint 查询。
- 机器详情拆分为概览、脚本、Runtime、凭据、不可读/重复组、历史/差异和 Actions 子路由；机器列表及所有明细查询（含用户、平台审计、审计事件）使用 `limit`/`offset` 分页并渲染上一页/下一页控件。
- 时间线按事件时间排序，显示自动、AI 和人工操作者来源。
- 审批卡片显示动作、参数摘要、过期时间和当前决定。
- 权限、脱敏、分页、错误状态和审计访问日志。

## 门禁

API 契约测试先于 UI 集成。测试验证已拒绝的动作不能在前端显示为可执行，敏感字段不出现在页面或浏览器日志，审计查询和状态显示与 Incident API 一致。
