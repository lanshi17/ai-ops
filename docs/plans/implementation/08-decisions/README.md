# 08 ADR 入口

Status: approved
Related: `SPEC-001`, `01-scope-and-governance.md`

本目录记录负责人确认的架构选择。ADR 在获得明确批准记录前保持 `draft`；`ADR-001` 已按仓库所有者 2026-12-21 指令标记为 `approved`。实现任务引用 ADR ID，不能把未决问题藏在代码默认值中。

| ADR | 主题 | 当前状态 | 影响阶段 |
| --- | --- | --- | --- |
| [ADR-001 平台代码边界与部署形态](ADR-001-platform-boundaries.md) | 平台代码目录、部署单元、版本和依赖编排 | approved | P0、P1 |
| [ADR-002 多用户访问与多机器执行模型](ADR-002-multi-user-multi-machine.md) | 用户 Token/RBAC、机器注册表、每机器脚本路由与盘点 | draft | P5+ |

后续候选 ADR 包括首批脚本清单、OpenClaw API 版本、审批语义映射、备份恢复目标、指标命名和灰度回退阈值。
