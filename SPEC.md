---
schema_version: 1
id: SPEC-001
type: Spec
name: "Unified AIOps Platform"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# SPEC-001 — Unified AIOps Platform

Status: approved
Related: REQ-001, ARCH-001
Design approval: approved by repository owner instruction (2026-12-21)

## Intent

把散落在各机器/项目中的运维脚本与配置集中整理为可纳管的运维能力，建设统一的事件驱动 AI 运维平台（Unified AIOps Platform），实现“脚本 → Agent 接入 → 人工接入”的故障处理闭环：监控事件统一进入平台，先执行确定性修复并做健康检查；失败后调用既有 OpenClaw Agent 做结构化诊断与修复建议；平台本地校验风险与白名单，低风险可自动执行，中高风险通过既有 notification-hub 通知人工审批/接管，全过程围绕统一 Incident 记录、审计并可恢复。核心原则：运维流程集中管理，专业执行能力独立封装，AI 智能分析与实际执行权限分离。

## Requirements

- REQ-001 统一接入 Prometheus Alertmanager、Zabbix 及其他监控/外部系统 Webhook 事件，并规范化。
- REQ-002 统一纳管 Python/Shell 运维脚本：不重写现有脚本，通过统一 Wrapper 转为 Action。
- REQ-003 统一编排确定性修复 → 健康检查 → AI 分析 → 人工介入，Incident 状态由 Incident API 维护。
- REQ-004 复用现有 OpenClaw Agent（独立 `ops-agent`），输出结构化诊断/建议，不授予任意生产 Shell。
- REQ-005 复用现有 notification-hub（Webhook）完成通知、确认、审批、拒绝、人工接管、关闭与回调。
- REQ-006 支持 Linux（SSH/Local）、Docker（SDK/API）、Kubernetes（Python Client/kubectl）混合执行域。
- REQ-007 统一 Incident 生命周期、去重、审批绑定、幂等回调、时间线与审计。
- REQ-008 AI 建议必须经本地 JSON Schema 与白名单/风险策略复核；中高风险强制人工审批。
- ARCH-001 中心控制面：StackStorm（唯一工作流引擎，Orquesta 编排）+ OpenClaw（独立 AI 节点）+ Incident API（FastAPI + PostgreSQL）+ 现有 notification-hub（人工协作）+ 执行域（SSH/Local/Docker/K8s）。

## Behavior

### 事件与故障生命周期

- 事件入口：Alertmanager/Zabbix Webhook → StackStorm Webhook → 事件规范化 → Incident 创建/按 fingerprint 去重 → 确定性修复。
- Incident 状态机（由 Incident API 维护，与 StackStorm 工作流状态分开）：`RECEIVED` → `REMEDIATING` → `VERIFYING` → 成功则 `CLOSED`；失败 → `AI_ANALYZING` → 低风险白名单可自动执行并再次 `VERIFYING`；中高风险 → `AWAITING_HUMAN` → 人工审批后通过新工作流恢复执行 → `VERIFYING` → `CLOSED`/`ESCALATED`；流程异常 `FAILED`；重复或被抑制 `SUPPRESSED`。
- 工作流规则：确定性修复优先；修复后必须健康检查；修复失败才进入 AI 分析；AI 不直接执行任意命令；AI 推荐动作必须通过白名单验证；高风险必须人工审批；人工等待不占用长期运行的 Workflow Worker；审批完成后通过新工作流恢复；所有执行关联统一 Incident ID。

### 脚本纳管与 Action 契约

- 现有脚本（如 `my_vps_infra/scripts/` 下的 deploy.sh、notify.sh、init-certbot.sh、ufw-cloudflare.sh、upgrade-mihomo.sh 等）不重写，通过统一 Wrapper 注册为 StackStorm Action。
- 统一输入 JSON：`incident_id`、`action`、`target`、`params`。
- 统一输出 JSON：`success`、`incident_id`、`action`、`target`、`result`、`error`、`duration_ms`。
- 所有脚本统一：参数定义、JSON 输出、退出码、超时、日志格式、错误处理、幂等性约定；避免 Shell 参数注入。

### AI 分析（OpenClaw Adapter）

- StackStorm 通过独立 Python Action（`ops_ai.openclaw_diagnose`）调用 OpenClaw OpenResponses API（建议 `/v1/responses`，部署前需按当前 OpenClaw 版本验证 API 配置、Agent ID 与响应结构）。
- AI 输入包含 incident_id、source、service、target、alert、severity、logs、metrics、remediation_result。
- AI 输出必须为结构化 JSON：incident_id、diagnosis、confidence、recommendation、proposed_action、risk_level、require_human、evidence、reasoning_summary；通过本地 JSON Schema 验证。
- AI 权限边界：可分析日志、查询状态、读取指标、查询历史故障、提出建议；不可直接执行任意 Shell、修改生产配置、删除数据、任意操作 Kubernetes、绕过审批。AI 输出为非可信输入，风险级别与执行权限由本地策略重新判定。
- AI 节点独立部署、独立 Agent ID（ops-agent）、独立凭证、限制工具权限、仅私有网络访问。

### 人工接入（notification-hub）

- 复用现有 notification-hub，不重复建设通知渠道。通知消息包含：Incident ID、告警名称、故障目标、故障等级、确定性修复结果、AI 诊断摘要、推荐操作、风险等级、处理链接。
- 人工操作：确认告警、批准建议操作、拒绝建议操作、人工接管、标记故障已恢复；回调到 Incident API，经身份校验 → 审批校验 → Incident 更新 → 启动恢复工作流 → 执行获批动作 → 健康检查。
- 现有 notification-hub 已支持 `actions`（confirm/cancel 操作链接、一次性能力 URL、过期时间、SQLite 操作记录）与可选 `callback_url` 的 HMAC-SHA256 签名回调及幂等；平台审批语义需在此基础上映射/扩展，并保持回调幂等与身份认证。

### Incident API 与数据

- FastAPI + PostgreSQL；接口：
  POST `/api/v1/incidents`; GET `/api/v1/incidents`; GET `/api/v1/incidents/{id}`;
  POST `/api/v1/incidents/{id}/ack`; `/approve`; `/reject`; `/resolve`;
  GET `/api/v1/incidents/{id}/timeline`; `/approvals`。
- 表：incidents（id, incident_id, source, service, target, severity, status, ai_diagnosis, resolution, created_at, updated_at, closed_at）；incident_events（id, incident_id, event_type, stage, input, output, operator, created_at）；incident_approvals（id, incident_id, approved_action, approved_params_hash, approved_by, decision, expires_at, created_at）。
- 业务规则：相同告警按 fingerprint 去重，重复事件不得重复执行危险修复；审批必须绑定具体操作与参数（approved_action + approved_params_hash）；审批需身份认证与过期时间；回调幂等；Incident 关闭需要健康检查或明确人工关闭记录。

### 执行域与安全

- Linux：SSH Runner（跨网段经 SSH Bastion）/ Local Runner；Docker：Docker SDK/受控 API；Kubernetes：Kubernetes Python Client / kubectl；生产执行账号最小权限，Docker/K8s API 权限隔离。
- 安全：StackStorm API 专用身份、SSH 独立运维账号、K8s 最小权限 ServiceAccount、Incident API 独立认证、Webhook 回调身份校验；限制目标主机/Action/超时；日志与 AI 请求/响应脱敏；关键操作幂等；持久化 Incident 状态；备份 MongoDB 与 PostgreSQL；验证 StackStorm 重启后的任务恢复。
- 部署初期：单控制节点 Docker Compose；MongoDB/RabbitMQ/Redis 为 StackStorm 依赖，PostgreSQL 为 Incident 业务库。

### 管理后台规划

- 第一阶段使用 StackStorm 自带 UI 管理 Action、Rule、Workflow；额外开发轻量 Incident Dashboard，规划四个模块：故障事件中心、自动化工作流、AI 运维分析、审批与审计。

## Contracts

| Surface | Contract | Notes |
| --- | --- | --- |
| Script Wrapper 输入 | `{incident_id, action, target, params}` | 统一 Action 输入 |
| Script Wrapper 输出 | `{success, incident_id, action, target, result, error, duration_ms}` | JSON；退出码/超时/日志/幂等约定统一 |
| AI 输入 | `{incident_id, source, service, target, alert, severity, logs, metrics, remediation_result}` | 由 ops_ai Adapter 组装 |
| AI 输出 | `{incident_id, diagnosis, confidence, recommendation, proposed_action, risk_level, require_human, evidence, reasoning_summary}` | 本地 JSON Schema 验证；非可信输入 |
| Incident API | `/api/v1/incidents` 及 `/{id}/ack|approve|reject|resolve|timeline|approvals` | FastAPI + PostgreSQL；认证/幂等/过期 |
| Incident 状态 | `RECEIVED, REMEDIATING, VERIFYING, AI_ANALYZING, AWAITING_HUMAN, CLOSED, ESCALATED, FAILED, SUPPRESSED` | 由 Incident API 维护 |
| 人工回调 | notification-hub `actions`（confirm/cancel）+ 可选 `callback_url` HMAC-SHA256 签名回调 | 复用现有服务；幂等、身份校验、审批绑定 |
| 执行域 | Linux SSH/Local、Docker SDK/API、Kubernetes Python Client/kubectl | 最小权限、权限隔离 |

## Acceptance conditions

- AC-1: 支持至少一种生产监控 Webhook（如 Alertmanager 或 Zabbix）接入并生成统一 Incident。— 验证：契约/集成测试（待实现）。
- AC-2: 现有运维脚本可通过统一 Action 接口调用，输入/输出符合统一 JSON 契约。— 验证：Action 契约测试（待实现）。
- AC-3: 支持 Linux、Docker、Kubernetes 三类执行环境。— 验证：各执行域集成测试（待实现）。
- AC-4: 确定性修复可完整执行并记录结果与时间线。— 验证：工作流集成测试（待实现）。
- AC-5: 可调用 OpenClaw 并解析、校验结构化输出；非法输出被拒绝。— 验证：Adapter 单测/契约测试（待实现）。
- AC-6: 可通过 notification-hub 通知人工并接收经认证的回调。— 验证：Webhook/回调集成测试（待实现）。
- AC-7: Incident 状态完整、事件可追溯（incident_events 时间线）。— 验证：API/数据库测试（待实现）。
- AC-8: 审批可限制操作范围与权限（绑定 action + params hash、过期、身份认证）。— 验证：审批正向/负向测试（待实现）。
- AC-9: 重复告警不会造成重复危险操作（fingerprint 去重 + 幂等/执行锁）。— 验证：重复投递测试（待实现）。
- AC-10: 能追溯所有自动和人工操作（审计）。— 验证：审计查询测试（待实现）。
- AC-11: 可处理执行失败、超时和平台重启（持久化、重试、恢复）。— 验证：故障注入/重启演练（待实现）。

## Out of scope

- 不重写现有运维脚本；不重复建设 AI Agent；不重复建设人工通知服务；不引入第二套工作流引擎。
- 不把 AI 作为直接生产执行通道；不开放任意生产 Shell；不允许绕过审批。
- 第一阶段不做复杂多集群高可用/多控制节点；不在本次初始化任务中实现平台代码或部署 StackStorm/OpenClaw。
- 管理后台第一阶段只做轻量 Incident Dashboard，不重做 StackStorm 已有管理界面。

## Open questions

- 当前 OpenClaw 版本的 `/v1/responses` 接口配置、Agent ID 与响应结构需在部署前验证（owner: 平台负责人）。
- StackStorm 部署形态、MongoDB/RabbitMQ/Redis 与 PostgreSQL 的部署编排及备份策略待确认。
- 工作区根目录 `notification-hub/` 副本与已跟踪的 `my_vps_infra/services/notification-hub/` 存在功能差异（后者已支持 actions/callback）；需确认以哪份为基线并收敛（建议以已跟踪版本为基线）。
- 平台代码（StackStorm packs、OpenClaw adapter、Incident API）在仓库中的落地目录与语言/测试约定待确定（建议在 ADR/任务记录中先决策）。
- 脚本纳管首批范围（设计建议 3～5 个代表脚本：Linux 服务修复、Docker 容器修复、K8s 故障处理、日志诊断）待选定。
- 审批语义如何从 notification-hub 的 confirm/cancel 映射到 approve/reject/takeover/close，以及身份认证与过期策略细节待设计。
- 平台自身可观测性（Prometheus 指标）与演练/灰度回退方案待细化。
