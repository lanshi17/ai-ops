# 08 ADR 入口

Status: approved
Related: `SPEC-001`, `01-scope-and-governance.md`

本目录记录负责人确认的架构选择。ADR 在获得明确批准记录前保持 `draft`；`ADR-001` 已按仓库所有者 2026-12-21 指令标记为 `approved`；`ADR-002` 至 `ADR-007` 已按仓库所有者会话指令（2026-12-25）标记为 `approved`（未生成 EPE 签名审批记录）。实现任务引用 ADR ID，不能把未决问题藏在代码默认值中。

| ADR | 主题 | 当前状态 | 影响阶段 |
| --- | --- | --- | --- |
| [ADR-001 平台代码边界与部署形态](ADR-001-platform-boundaries.md) | 平台代码目录、部署单元、版本和依赖编排 | approved | P0、P1 |
| [ADR-002 多用户访问与多机器执行模型](ADR-002-multi-user-multi-machine.md) | 用户 Token/RBAC、机器注册表、每机器脚本路由与盘点 | approved | P5+ |
| [ADR-003 Job 派发与主机侧拉取执行](ADR-003-job-dispatch-and-pull-execution.md) | 统一 Job/租约、告警生命周期、SSH 主机指纹与 Watchdog | approved | P0 |
| [ADR-004 全生命周期运维与治理模块](ADR-004-lifecycle-ops-modules.md) | 诊断上下文、资产目录、定时/批量发布、变更回滚、知识复盘、密钥破窗、可观测性 | approved | P1、P2 |
| [ADR-005 Dashboard 实时事件流与效能遥测](ADR-005-realtime-stream-telemetry.md) | Job 日志流、SSE 事件流、Dashboard 实时刷新、运维/AI 遥测指标 | approved | P2 |
| [ADR-006 飞书交互式审批卡片](ADR-006-feishu-approval-cards.md) | 飞书卡片发送、绑定参数摘要的审批/拒绝按钮、卡片 action 回调与白名单校验 | approved | P2 |
| [ADR-007 架构收敛](ADR-007-architecture-convergence.md) | 模块化单体、单执行管线、统一目录模型与控制面/执行面边界 | approved | P0 后续重构 |
| [ADR-008 网络安全预防与监控模块](ADR-008-network-security-module.md) | 网络攻击事件接入/去重、暴露面与防火墙漂移风险、受控封禁名单与 Dashboard | reviewed | P3 网络安全 |
| [ADR-009 SSH 硬件资源与每日网络攻击拦截监控](ADR-009-ssh-hardware-and-network-monitoring.md) | 只读 SSH 采集硬件资源/UFW+sshd 攻击日志、每日攻击统计与 Dashboard 展示 | reviewed | P3 硬件与网络安全观测 |

后续候选 ADR 包括首批脚本清单、OpenClaw API 版本、审批语义映射、备份恢复目标、指标命名和灰度回退阈值。

## 状态审计（ADR-007 阶段 5）

审计日期：2026-12-25。初始审计记录当前事实；仓库所有者已通过会话指令
（2026-12-25）批准阶段 5 收口：6 份 ADR、7 个 SPEC 原 draft 章节和 43 份
原 draft TASK 均标记 `design_status: approved`，`ADR-002` 的
`implementation_status` 修正为 `implemented`。本仓库当前没有可用的仓库所有者
SSH 签名私钥，因此**未生成 EPE 签名审批记录**；批准依据为所有者会话明确指令。

| 设计记录 | design_status | implementation_status | verification_status | 所有者决定 |
| --- | --- | --- | --- | --- |
| ADR-002 多用户/多机器 | approved | implemented（阶段 5 修正） | pending | 2026-12-25 批准 |
| ADR-003 Job 派发与拉取执行 | approved | in_progress | pending | 2026-12-25 批准 |
| ADR-004 生命周期与治理模块 | approved | in_progress | pending | 2026-12-25 批准 |
| ADR-005 实时事件流与遥测 | approved | in_progress | pending | 2026-12-25 批准 |
| ADR-006 飞书审批卡片 | approved | in_progress | pending | 2026-12-25 批准 |
| ADR-007 架构收敛 | approved | in_progress | pending | 2026-12-25 批准（阶段 5 收口） |

SPEC 原 draft 章节（7 个）：多用户/多机器（TASK-005）、Admin 登录（TASK-037）、
dsh-pi 自动分诊（TASK-038）、P0 闭环与 Job（TASK-042）、P1/P2 生命周期
（TASK-043）、实时流与遥测（TASK-044）、飞书审批卡片（TASK-045）。这些章节
已按所有者会话指令（2026-12-25）标记 `Status: approved`，对应实现任务记录均为
`implemented`/`passed`。
历史 TASK 文档：`TASK-002` 无 frontmatter（保留为实施计划）；`TASK-004` 至
`TASK-046` 共 43 份均已按所有者会话指令（2026-12-25）标记
`design_status: approved`，保留 `implementation_status: implemented`、
`verification_status: passed`。`TASK-003` 已批准的基线任务保持不变。
