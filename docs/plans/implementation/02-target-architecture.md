---
schema_version: 1
id: ARCH-001
type: Architecture
name: "Unified AIOps Platform target architecture"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# 02 目标架构

Status: approved
Design approval: approved by repository owner instruction (2026-12-21)
Related: `SPEC-001`, `ARCH-001`, `MOD-INCIDENT`, `MOD-ORCHESTRATION`, `MOD-AI`, `MOD-APPROVAL`, `MOD-EXECUTION`

## 架构目标

`ARCH-001` 的中心控制面由 Incident API、Job 派发器、dsh-pi Adapter 和现有 notification-hub 组成；StackStorm 作为可选兼容触发/适配层保留（见 `ADR-003`）。控制面保存状态、策略与 Job 租约，执行域由主机侧拉取 Worker 经 Action Wrapper 执行。AI 只能提供诊断和建议，动作权限由本地策略和人工审批共同决定。

## 逻辑拓扑

```text
Alertmanager / Zabbix / 外部 Webhook
                |
                v
      StackStorm Webhook + 规范化 Rule
                |
                +--> Incident API <--> PostgreSQL
                |        |
                |        +--> timeline / approvals / dedup
                |
                +--> 确定性 Action Wrapper --> Linux / Docker / Kubernetes Runner
                |                                  |
                |                                  +--> 健康检查
                |
                +--> OpenClaw Adapter --> ops-agent
                |        |
                |        +--> Schema + 白名单 + 风险重判
                |
                +--> notification-hub --> 人工确认/审批/接管/关闭
                                         |
                                         +--> HMAC 回调 --> Incident API
```

## 模块边界

| 模块 | 稳定 ID | 输入 | 输出 | 状态归属 |
| --- | --- | --- | --- | --- |
| 事件接入 | `MOD-INGEST` | Webhook 事件 | 规范化事件 | StackStorm Rule |
| Incident 核心 | `MOD-INCIDENT` | 规范化事件、审批、执行结果 | Incident、时间线、审批记录 | Incident API |
| 编排 | `MOD-ORCHESTRATION` | Incident 状态和策略 | 工作流运行、Action 调用 | StackStorm |
| AI 分析 | `MOD-AI` | 告警、日志、指标、修复结果 | 结构化诊断和建议 | Incident API 保存结果 |
| 人工审批 | `MOD-APPROVAL` | Incident 摘要、回调 | 审批决定或接管 | Incident API |
| 执行域 | `MOD-EXECUTION` | 已验证 Action 和参数 | 结果、退出码、健康检查 | Runner 与 Incident 时间线 |
| 管理视图 | `MOD-DASHBOARD` | Incident API 查询 | 故障中心、审批和审计视图 | 前端只读为主 |
| 共享核心 | `MOD-CORE` | 配置、错误、安全、Schema、数据库基座 | 公共能力与状态机 | 各模块单向依赖 |
| 网络安全 | `MOD-NETSEC` | 安全设备 Webhook/手工事件、机器盘点网络字段 | 攻击事件、暴露面/风险发现、受控封禁名单 | Incident API 与 PostgreSQL |
| SSH 硬件与攻击观测 | `COMP-SSH-MONITORING` | 机器注册表、本地/SSH 固定只读命令、UFW/sshd 日志 | 资源快照、每日攻击拦截统计与聚合样本事件 | Incident API 与 PostgreSQL |

执行闭环：控制面把审批通过、AI 低风险修复、Runbook 确定性路由与手动操作写入
`jobs` 队列；主机侧 `triage_worker` 通过出向 HTTPS 认领本机 Job 并续约，经
Action Wrapper 校验后执行并回传结果；租约过期由控制面回收。`machine_agent`
容器保持只读上报与心跳，不执行运维脚本。

## 状态与控制流

Incident API 维护 `RECEIVED`、`REMEDIATING`、`VERIFYING`、`AI_ANALYZING`、`AWAITING_HUMAN`、`CLOSED`、`ESCALATED`、`FAILED`、`SUPPRESSED`。StackStorm 工作流状态独立保存，等待人工时结束当前工作流，审批完成后启动新的恢复工作流。

每次状态变更必须写 `incident_events`。重复 fingerprint 只更新重复计数和时间线，不能再次执行危险 Action。审批记录绑定 `approved_action` 和 `approved_params_hash`，参数发生变化时必须重新审批。

## 信任边界

- Webhook 输入、AI 响应和人工回调都是非可信输入。
- Incident API 是状态和策略的权威来源，StackStorm 不能凭本地内存推断审批结果。
- Runner 只接收注册过的 Action 名称和经过 Schema 校验的参数。
- 生产凭证只进入受控 Secret 存储，日志和 AI 上下文必须脱敏。
- 所有执行必须带 `incident_id`，所有输出必须可关联到时间线。

## 部署单元

首期规划以下单元，具体镜像和版本在 ADR-001 中确认。

1. StackStorm 控制节点及其 MongoDB、RabbitMQ、Redis 依赖。
2. Incident API 和 PostgreSQL。
3. OpenClaw Agent 节点及独立 `ops-agent` 凭证。
4. notification-hub，作为外部部署服务通过 `/notify` 与签名回调接入，不在本仓库维护副本。
5. 受控 Runner 主机或执行服务，分别隔离 Linux、Docker 和 Kubernetes 权限。
6. 轻量 Incident Dashboard。
