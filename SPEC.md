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

- 现有运维脚本（如 deploy.sh、notify.sh、init-certbot.sh、ufw-cloudflare.sh、upgrade-mihomo.sh 等，由部署环境提供，不在本仓库）不重写，通过统一 Wrapper 注册为 StackStorm Action。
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
- 人工通知接入外部部署的 notification-hub 服务，继续通过 `/notify`、`actions` 与签名回调接入平台审批流程；其代码不在本仓库。
- 平台代码（StackStorm packs、OpenClaw adapter、Incident API）在仓库中的落地目录与语言/测试约定待确定（建议在 ADR/任务记录中先决策）。
- 脚本纳管首批范围（设计建议 3～5 个代表脚本：Linux 服务修复、Docker 容器修复、K8s 故障处理、日志诊断）待选定。
- 审批语义如何从 notification-hub 的 confirm/cancel 映射到 approve/reject/takeover/close，以及身份认证与过期策略细节待设计。
- 平台自身可观测性（Prometheus 指标）与演练/灰度回退方案待细化。

## Multi-user and multi-machine expansion (draft, TASK-005)

Status: draft — owner approval pending. This section adds scope for the
single-owner/multiple-host deployment without changing the approved baseline
above.

- REQ-009 支持多用户身份与最小权限：平台账号（`admin`、`operator`、`viewer`）与可撤销/可过期的 API Token；Token 只保存摘要，明文只在创建时返回一次；写操作、审批与机器管理按角色限制，用户 Token 的操作者身份由认证主体决定，不能由请求体冒充。
- REQ-010 支持多机器统一注册与作用域：机器注册表维护机器 ID、名称、地址、传输方式（local/ssh）、环境、标签、启停状态与最近心跳；Incident 可关联 `machine_id`、按机器筛选，并保留旧版无机器记录的兼容路径。
- REQ-011 支持按机器路由既有运维脚本：机器注册配置将目标解析为机器身份；每台机器使用独立的脚本清单与 SHA-256 完整性校验；`local` 机器沿用本地 Wrapper，`ssh` 机器通过受控 SSH 执行固定 argv；未在该机器登记的脚本 Action 不得回退到其他机器的脚本。
- REQ-012 支持机器盘点上报：各机器本地只读盘点结果可通过认证 API 上报并按机器保存摘要，记录 `last_seen_at` 与盘点状态；盘点器与运行时绑定审计保持只读。

Contracts added by this draft:

| Surface | Contract | Notes |
| --- | --- | --- |
| 用户与 Token API | `/api/v1/auth/whoami`, `/api/v1/users`, `/api/v1/users/{id}/tokens` | 管理员管理用户与 Token；所有写接口要求 `operator` 或 `admin`；Token 摘要存储 |
| 机器 API | `/api/v1/machines`, `/api/v1/machines/{id}`, `/api/v1/machines/{id}/heartbeat`, `/api/v1/machines/{id}/inventory` | 机器管理与盘点上报；`machine_id` 进入 Incident 与审计筛选 |
| 机器执行配置 | `AIOPS_MACHINE_REGISTRY` YAML | 目标到机器清单/传输方式的映射；路径与密钥只引用环境变量名 |

Acceptance conditions added:

- AC-12: 管理 Token 可创建/更新/停用用户与 Token；用户 Token 按角色访问且撤销/过期/停用后立即失效；明文 Token 不落库、不出现在列表或审计中。— 验证：身份与 RBAC 测试。
- AC-13: 可注册多台机器并关联 Incident；按 `machine_id` 过滤 Incident 与审计；机器盘点可上报并返回摘要；旧版单 Token 与无机器 Incident 测试保持通过。— 验证：机器 API、迁移与回归测试。
- AC-14: 同一脚本 Action 可在不同机器拥有不同清单；目标路由只在对应机器执行，SSH 执行使用固定 argv 与 SHA-256 校验，禁用机器/未知机器/未登记脚本被拒绝。— 验证：Action Wrapper 路由与 SSH 替身测试。

## Admin session login for Dashboard (draft, TASK-037)

Status: draft — owner instruction 2026-12-23: Dashboard 改用管理员账号密码登录，
删除页面 API Token 输入/会话存储与页面 Token 管理；外部 API/机器/StackStorm
的 Bearer Token 认证保留。

- REQ-015 支持 Dashboard 管理员密码登录：管理员凭证由
  `AIOPS_ADMIN_USERNAME` + `AIOPS_ADMIN_PASSWORD_HASH`（scrypt 哈希，启动时幂等
  同步）配置；仅当前配置且启用的 `admin` 账号可登录；登录失败返回通用
  `UNAUTHENTICATED`，未配置返回 `AUTH_NOT_CONFIGURED`。
- REQ-016 支持服务端可撤销会话：登录签发随机不透明会话令牌，数据库只保存
  SHA-256 摘要；Cookie 为 `HttpOnly`、`SameSite=Lax`、HTTPS 自动 `Secure`，
  受 `AIOPS_SESSION_TTL_SECONDS` 约束；退出登录吊销会话，管理员停用/降权/改密
  后旧会话立即失效。Cookie 认证请求的操作者/审批者绑定认证主体，不能由请求体
  冒充。
- REQ-017 Dashboard 不再提供 API Token 输入、`sessionStorage` 存储或页面 Token
  创建/列表/吊销；用户管理与平台审计保留并仅对管理员会话可见。外部机器上报、
  StackStorm、CLI 与 API 客户端继续使用现有 Bearer Token 端点，不改变其契约。

Contracts added by this draft:

| Surface | Contract | Notes |
| --- | --- | --- |
| 管理员会话 API | `POST /api/v1/auth/login`, `POST /api/v1/auth/logout`, `GET /api/v1/auth/whoami` | JSON 用户名/密码登录；HttpOnly 会话 Cookie；`admin_session` 认证主体 |
| 管理员凭证配置 | `AIOPS_ADMIN_USERNAME`, `AIOPS_ADMIN_PASSWORD_HASH`, `AIOPS_ADMIN_DISPLAY_NAME`, `AIOPS_SESSION_TTL_SECONDS` | 仅环境变量提供；哈希由 `python -m aiops.passwords hash` 生成 |
| Dashboard 登录界面 | `#login-form`, `#login-username`, `#login-password`, `#logout-button` | 不包含 API Token 输入或 Token 管理 DOM/JS |

Acceptance conditions added:

- AC-15: 配置管理员凭证后可用用户名/密码登录 Dashboard 并访问用户/机器/Incident/
  审计 API；错误密码、停用/降权/非当前配置管理员、过期或吊销会话均被拒绝。—
  验证：管理员会话与浏览器 E2E 测试。
- AC-16: 会话 Cookie 具备 `HttpOnly`/`SameSite=Lax`/路径与过期属性，HTTPS 设置
  `Secure`；数据库只保存会话摘要与密码哈希，不保存明文；退出/改密吊销旧会话。—
  验证：登录/退出/改密测试与数据库断言。
- AC-17: Dashboard 静态页面与脚本不含 API Token 输入、`sessionStorage` 或页面
  Token 管理；Bearer 服务/用户 Token 与机器上报/StackStorm 现有测试保持通过；
  PostgreSQL 迁移 `0005_admin_sessions.sql` 幂等。— 验证：静态断言、全量 pytest
  与迁移测试。

## Automated dsh-pi triage and human escalation (draft, TASK-038)

Status: draft — owner instruction 2026-12-23: 运维告警自动调用 dsh-pi SDK 处置，
无法安全解决时通知通讯渠道（如飞书）人工介入。

- REQ-018 支持自动分诊 Worker 轮询新告警（`RECEIVED`/`AI_ANALYZING`），按最大
  事件年龄避免重放历史积压；将 Incident 推进到 `AI_ANALYZING` 后通过 DeepSeek
  Harness Python SDK 挂载既有 dsh-pi profile、技能与凭据调用诊断；提示词只含
  脱敏上下文与本地 Action 目录，子进程启动时剥离 `AIOPS_*` 密钥环境变量。
- REQ-019 诊断输出继续经过严格 Schema、Action 白名单与本地风险策略；可选
  `proposed_params` 按 Action JSON Schema 校验并绑定到待审批记录，使人工审批
  具备具体参数摘要。仅当本地策略判定 `auto_executable` 且动作是非只读、非
  `notify.send` 的修复动作时才通过受控 Action Wrapper 自动执行并验证；其余
  情况（失败、拒绝、缺参、只读、需审批）一律人工介入，不得绕过审批或任意 Shell。
- REQ-020 人工审批/升级通过 notification-hub 的指定渠道（如 `feishu`）发送
  脱敏通知和 Dashboard 链接；通知失败由本地 SQLite 状态保留并在后续轮询重试，
  不静默丢弃。Worker 仅运行在拥有 dsh-pi 配置与执行边界的主机侧，不把凭据
  放入 Railway 控制面。
- REQ-021 支持人工在处理表单中填写“给 dsh-pi 的处理方向”：`POST /api/v1/incidents/{id}/guidance`
  持久化脱敏方向、写入 `operator_guidance` 时间线、将旧待审批标记为 `superseded`，
  并使 Incident 回到 `AI_ANALYZING` 供 Worker 带 `operator_guidance` 重新分析；
  方向不能绕过 Schema、Action 白名单、风险与人工审批规则。
- REQ-022 支持飞书自建应用机器人在群内被 @ 提及后触发 dsh-pi 自动分诊：
  `POST /api/v1/feishu/events` 校验 Verification Token/Encrypt Key 签名、解密事件、
  仅接受白名单群与发送者的群聊文本 @ 提及；按 `message_id` 持久化去重，创建
  `source=feishu` 的 Incident 交给现有自动分诊 Worker，并通过飞书应用机器人回复
  处理链接；未配置白名单时忽略事件，群成员提及不被视为用户认证。
- REQ-023 自动分诊 Worker 支持模型路由耗尽兜底：`AIOPS_DSH_PI_FALLBACK_MODELS`
  配置逗号分隔的 `provider:model` 备用路由，主路由或备用路由出现额度耗尽、
  上游错误、调用超时或输出无效时依次尝试下一路由；全部失败保留最后错误并
  升级人工；每个路由的输出仍必须通过相同 Schema、Action 白名单、风险策略与
  人工审批。

Contracts added by this draft:

| Surface | Contract | Notes |
| --- | --- | --- |
| 自动分诊 Worker | `python -m aiops.triage_worker [--once]` / `aiops-triage-worker` | 主机侧守护进程；SQLite 状态与重试；可选 `[triage]` 依赖 |
| AI 输出扩展 | `proposed_params`（可选对象） | 需通过本地注册 Action 的 JSON Schema；用于可自动执行或绑定审批 |
| 处理方向 | `POST /api/v1/incidents/{id}/guidance` + Incident `triage_guidance` | 脱敏保存、幂等 request_id、`operator_guidance` 事件、旧待审批 superseded |
| 飞书群触发 | `POST /api/v1/feishu/events` + `feishu_message_receipts` | 飞书事件验证/解密、白名单、按 message_id 去重、创建 Incident、线程回复 |
| 模型路由兜底 | `AIOPS_DSH_PI_FALLBACK_MODELS` + `DshPiSdkClient.fallback_routes` | provider/model 依次切换、失败原因记录、末次错误升级 |
| 分诊配置 | `AIOPS_TRIAGE_*`, `AIOPS_DSH_PI_BACKEND`, `AIOPS_DSH_PI_DSH_BIN/PROFILE/DSH_HOME/PROVIDER/MODEL` | 见 `deploy/triage-worker.env.example` 与 operations 文档；SDK 服务端由 dsh-pi `sdk` profile 及其内置 SDK patch 提供 |

Acceptance conditions added:

- AC-18: 新告警自动进入 dsh-pi 诊断；历史超龄告警不被重放；评审/执行/审批/
  升级阶段本地状态幂等，Worker 重启可恢复未完成动作或待发通知。— 验证：Worker
  单元测试与本地实机/生产烟测。
- AC-19: 低风险且参数合法的非只读修复动作可通过 Action Wrapper 自动执行并
  关闭 Incident；只读、通知、缺参、拒绝、执行失败或 Agent 失败均升级/待审批，
  不执行任意动作。— 验证：正负向 Worker、AI 策略与 Action Wrapper 测试。
- AC-20: 人工介入与审批通知包含 Incident/告警/诊断/动作/原因/Dashboard 链接，
  渠道可配置为 `feishu`，无未脱敏凭据；通知失败可重试。— 验证：通知 payload
  与重试单元测试。
- AC-21: 处理表单可提交给 dsh-pi 的处理方向；API 幂等、越权/终态拒绝、旧审批
  superseded，Worker 在 Incident 为 `AI_ANALYZING` 时携带脱敏方向重新诊断。—
  验证：处理方向 API、Worker 与浏览器 E2E 测试。
- AC-22: 飞书群 @机器人 事件通过签名/Token 校验并去重后创建 Incident，自动分诊
  Worker 可拾取并调用 dsh-pi；非白名单群/用户、无 @、非文本和重复事件不重复
  创建 Incident/回复；回复链路失败不回滚已创建 Incident。— 验证：飞书事件 API、
  客户端与 Worker 测试。
- AC-23: 主模型额度耗尽/上游错误/超时/无效输出时可自动切换备用 provider/model
  完成诊断，全部路由失败才升级人工；备用模型输出仍受同一策略和审批约束。—
  验证：SDK 路由 fallback、配置解析与 Worker 测试。
