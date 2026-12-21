# 01 范围与治理

Status: approved
Related: `SPEC-001`, `TASK-002`, `CHANGE-002`

## 目标

把平台首期可交付范围固定为一个事件驱动的故障处理闭环。监控事件进入统一 Incident，先走确定性修复和健康检查，失败后进入 AI 诊断和人工审批，所有执行和人工操作写入同一条时间线。

## 需求到交付包映射

| 需求 | 交付包 | 主要文档 | 验收入口 |
| --- | --- | --- | --- |
| REQ-001 监控事件接入 | 事件规范化和入口规则 | [目标架构](02-target-architecture.md)、[Incident API 契约](03-contracts/incident-api.md) | AC-1、AC-9 |
| REQ-002 脚本纳管 | Action Wrapper 和 StackStorm pack | [Action 契约](03-contracts/action-wrapper.md)、[StackStorm 方案](04-components/stackstorm-pack.md) | AC-2 |
| REQ-003 故障编排 | Incident 状态机和 Orquesta 工作流 | [目标架构](02-target-architecture.md)、[Incident API 方案](04-components/incident-api.md) | AC-4、AC-7、AC-11 |
| REQ-004 OpenClaw 接入 | AI Adapter 和权限隔离 | [AI 契约](03-contracts/ai-adapter.md)、[OpenClaw 方案](04-components/openclaw-adapter.md) | AC-5 |
| REQ-005 人工接入 | notification-hub 通知与回调 | [审批回调契约](03-contracts/approval-callback.md)、[人工审批方案](04-components/notification-approval.md) | AC-6、AC-8 |
| REQ-006 混合执行域 | Linux、Docker、Kubernetes Runner | [执行域方案](04-components/execution-runners.md) | AC-3 |
| REQ-007 Incident 生命周期 | 去重、审批绑定、时间线和审计 | [Incident API 契约](03-contracts/incident-api.md) | AC-7、AC-9、AC-10 |
| REQ-008 AI 安全复核 | Schema、白名单和风险重判 | [AI 契约](03-contracts/ai-adapter.md)、[运维治理](07-operations-and-governance.md) | AC-5、AC-8 |

## 首期边界

首期包含单控制节点的 StackStorm 部署、Incident API、PostgreSQL、OpenClaw 独立 Agent、已跟踪 notification-hub 和三类执行域。首期使用 StackStorm 自带 UI 管理 Action、Rule 和 Workflow，只规划轻量 Incident Dashboard。

首期不包含多控制节点高可用、复杂多集群调度、重写既有运维脚本、第二套通知服务、第二套工作流引擎和任意生产 Shell。生产部署仍需另行授权和演练记录。

## 责任边界

| 边界 | 负责内容 | 禁止事项 |
| --- | --- | --- |
| StackStorm | 事件路由、编排、白名单 Action、重试和恢复工作流 | 绕过 Incident API 直接改变审批状态 |
| Incident API | Incident 状态、时间线、去重、审批绑定、审计查询 | 执行主机命令或信任 AI 输出 |
| OpenClaw Adapter | 组装上下文、调用 Agent、校验响应 | 直接执行 Shell、kubectl 或 Docker 操作 |
| notification-hub | 通知、确认/取消能力 URL、签名回调 | 自行决定生产动作权限 |
| Runner | 按白名单执行已批准的脚本或 API 操作 | 接收任意命令字符串 |
| 人工操作者 | 审批、拒绝、接管、关闭 | 修改已批准参数后复用旧审批 |

## 决策清单

以下项目保持未决，进入 [ADR 入口](08-decisions/README.md) 后再转为实现约束。

- OpenClaw 当前版本的 `/v1/responses` 配置、Agent ID 和响应字段。
- StackStorm、MongoDB、RabbitMQ、Redis 和 PostgreSQL 的部署编排。
- 平台代码在本仓库中的目录和语言约定。
- 首批纳管脚本及其幂等行为。
- notification-hub 的 confirm/cancel 与 approve/reject/takeover/close 语义映射。
- 平台自身指标、备份恢复目标和灰度回退窗口。
