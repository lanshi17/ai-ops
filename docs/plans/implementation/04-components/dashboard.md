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
- 各模块入口页只展示关键统计学指标与可视化图表（KPI、状态/严重度/类型/
  环境分布与 7 天趋势）及子路径入口卡片；详细表格、筛选、注册/创建表单、
  事件处置、封禁审批、暴露发现/漂移、用户管理与平台审计、审计事件查询分别
  位于 `/dashboard/incidents/list/`、`/dashboard/machines/list/`、
  `/dashboard/network-security/events/`、`/blocklist/`、`/exposure/`、
  `/dashboard/users/manage/`、`/dashboard/audit/events/` 子路径。
- 信息可发现性与详情导航按 [Dashboard 用户故事](../../../USER_STORIES.md) 对齐：
  各模块入口页顶部提供主入口链接；机器中心增加“机器快捷入口”卡片（优先展示
  需关注机器，直接进入单机详情）；机器列表每行提供显式“查看详情”；机器详情
  首屏展示身份/心跳摘要与关注项，并在概览提供 7 个信息导航卡片（脚本盘点、
  Runtime 未覆盖、凭据扫描、不可读与重复组、盘点历史与差异、硬件资源、
  Actions）及分区计数；脚本筛选使用中文标签并支持清除筛选。
- 模块入口统计数据来自 `GET /api/v1/dashboard/{incidents,machines,users,audit}/summary`
  （按 `machine_scope`；users 仅 admin）与既有
  `GET /api/v1/network-security/overview` 扩展字段；入口页本身不放置明细表格。
- 机器中心入口增加 CPU/GPU/内存/磁盘平均与最高指标及按机器资源图表；机器详情
  增加 `resources` 分区展示最新资源、GPU/网络明细和资源历史；网络安全入口
  展示今日/近 7 天攻击拦截 KPI、每日尝试/拦截趋势与 Top 来源/类型，事件子页
  展示每日攻击拦截统计表（数据来自 `GET /api/v1/network-security/attacks`）。
- TASK-056 增量：机器中心快捷入口支持搜索与“仅看需关注”；机器列表接入
  `GET /api/v1/machines` 的 `q`/`status`/`environment`/`transport` 服务端筛选，
  筛选与分页写入 URL query，注册成功清除筛选；机器列表进入详情时附带
  `from` 上下文，详情返回链接与分区导航保留筛选/分页；机器快照差异从原始
  JSON 改为结构化变更分组；补充 200% 缩放等效视口、320px 与长 Machine ID/
  路径的无横向溢出回归。
- TASK-057 增量：以 `history.state` 保存当前页滚动位置并在刷新/返回时恢复，
  列表进入详情通过 `from` 与 `_scroll` 保留筛选/分页/滚动上下文；Incident、
  审计事件、网络事件、暴露发现、用户列表筛选与分页同步到 URL query；修复
  网络入口刷新按钮 ID 不匹配、未定义 CSS token，以及空数据库下网络安全
  overview 的未初始化状态变量导致的 500 与页面渲染失败。
- TASK-058 增量：机器详情页内部各分区接入 URL query 记忆，`scripts` 状态/
  策略类别/路径关键字与 scripts/runtime/secrets/notes/history/resources/
  actions 分区/子列表分页 offset 在刷新、返回与分区切换后恢复；分区导航
  href 携带当前筛选、分页和 `from` 列表上下文，继续不使用浏览器存储。
- TASK-059 增量：修复 Incident 列表 `machine_id` 筛选在刷新/返回后丢失；
  机器中心快捷搜索与“仅看需关注”写入 URL 并在详情返回后保持；Incident 权限
  请求分页 `permission_offset` 与每日攻击统计分页 `attack_offset` 写入 URL
  并恢复；同页刷新保留审批历史展开状态、dsh-pi 权限模式未提交选择和用户管理
  行内未保存草稿；修复数据面板 Agent 表横向滚动、健康横幅错误/趋势空状态、
  登录标题样式、扫描不可读文件空列、时间线高亮、Incident 加载失败占位、审计
  加载/错误占位与网络安全子页错误提示等渲染问题。
- TASK-060 增量：数据面板机器表、网络事件/每日攻击统计/暴露发现/暴露面机器
  链接、网络事件 Incident 链接与 Incident 详情机器链接携带 `from` 返回上下文，
  返回来源页面时恢复筛选/分页/滚动并显示“返回上一页”等正确文案；机器详情
  历史分区 `diff_snapshot` 与网络安全暴露面 `drift_machine`/`detail_machine`
  写入 URL query 并在刷新/返回时恢复，竞态请求丢弃旧响应；恢复滚动后清理
  `_scroll` query 并保留其他 query；继续不使用 `localStorage`/`sessionStorage`。

## 门禁

API 契约测试先于 UI 集成。测试验证已拒绝的动作不能在前端显示为可执行，敏感字段不出现在页面或浏览器日志，审计查询和状态显示与 Incident API 一致。
