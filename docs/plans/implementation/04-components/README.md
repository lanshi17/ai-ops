# 04 组件实施方案

Status: approved
Related: [目标架构](../02-target-architecture.md)、[契约目录](../03-contracts/README.md)、[阶段交付计划](../05-delivery-phases.md)

| 组件 | 稳定 ID | 计划输出 | 首要依赖 |
| --- | --- | --- | --- |
| Incident API | `COMP-INCIDENT-API` | FastAPI 服务、PostgreSQL 迁移、API/数据库测试 | Incident 契约 |
| StackStorm pack | `COMP-STACKSTORM-PACK` | sensors、rules、actions、workflows、schemas | Action 契约、Incident API |
| OpenClaw Adapter | `COMP-OPENCLAW-ADAPTER` | Python Action、客户端、Schema、脱敏器 | AI 契约、OpenClaw 版本确认 |
| notification-hub 集成 | `COMP-NOTIFICATION-APPROVAL` | 通知模板、callback adapter、回调测试 | 审批契约、已跟踪服务 |
| 执行域 | `COMP-EXECUTION-RUNNERS` | Linux、Docker、Kubernetes Runner | Action 契约、权限清单 |
| Incident Dashboard | `COMP-INCIDENT-DASHBOARD` | 只读故障中心、审批和审计视图 | Incident API |
| Network security | `COMP-NETSEC` | 网络攻击事件接入、暴露面/漂移风险发现、受控封禁名单与 Dashboard 网络安全页 | Incident 契约、机器盘点 |
| SSH monitoring | `COMP-SSH-MONITORING` | 只读 SSH/本地采集 CPU/GPU/内存/磁盘/网络资源与每日 UFW/sshd 攻击拦截统计并上传控制面 | 机器注册表、OpenSSH、Incident API |

每个组件文档都包含建议目录、依赖、接口、测试、证据和停止条件。实现前必须把未决选项写入 ADR，并在任务记录中声明实际写入范围。
