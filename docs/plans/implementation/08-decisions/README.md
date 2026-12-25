# 08 ADR 入口

Status: approved
Related: `SPEC-001`, `01-scope-and-governance.md`

本目录记录负责人确认的架构选择。ADR 在获得明确批准记录前保持 `draft`；`ADR-001` 已按仓库所有者 2026-12-21 指令标记为 `approved`。实现任务引用 ADR ID，不能把未决问题藏在代码默认值中。

| ADR | 主题 | 当前状态 | 影响阶段 |
| --- | --- | --- | --- |
| [ADR-001 平台代码边界与部署形态](ADR-001-platform-boundaries.md) | 平台代码目录、部署单元、版本和依赖编排 | approved | P0、P1 |
| [ADR-002 多用户访问与多机器执行模型](ADR-002-multi-user-multi-machine.md) | 用户 Token/RBAC、机器注册表、每机器脚本路由与盘点 | draft | P5+ |
| [ADR-003 Job 派发与主机侧拉取执行](ADR-003-job-dispatch-and-pull-execution.md) | 统一 Job/租约、告警生命周期、SSH 主机指纹与 Watchdog | draft | P0 |
| [ADR-004 全生命周期运维与治理模块](ADR-004-lifecycle-ops-modules.md) | 诊断上下文、资产目录、定时/批量发布、变更回滚、知识复盘、密钥破窗、可观测性 | draft | P1、P2 |
| [ADR-005 Dashboard 实时事件流与效能遥测](ADR-005-realtime-stream-telemetry.md) | Job 日志流、SSE 事件流、Dashboard 实时刷新、运维/AI 遥测指标 | draft | P2 |
| [ADR-006 飞书交互式审批卡片](ADR-006-feishu-approval-cards.md) | 飞书卡片发送、绑定参数摘要的审批/拒绝按钮、卡片 action 回调与白名单校验 | draft | P2 |
| [ADR-007 架构收敛](ADR-007-architecture-convergence.md) | 模块化单体、单执行管线、统一目录模型与控制面/执行面边界 | draft | P0 后续重构 |

后续候选 ADR 包括首批脚本清单、OpenClaw API 版本、审批语义映射、备份恢复目标、指标命名和灰度回退阈值。
