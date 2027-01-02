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

Status: approved — repository owner explicit instruction in session (2026-12-25). Original note: — owner approval pending. This section adds scope for the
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

Status: approved — repository owner explicit instruction in session (2026-12-25). Original note: — owner instruction 2026-12-23: Dashboard 改用管理员账号密码登录，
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

Status: approved — repository owner explicit instruction in session (2026-12-25). Original note: — owner instruction 2026-12-23: 运维告警自动调用 dsh-pi SDK 处置，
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
  上游错误、调用超时或输出无效时依次尝试下一路由；全部路由因额度耗尽/限流
  失败时，Worker 保留 `AI_ANALYZING` 并按有界指数退避自动重试（最大连续失败
  次数、基础延时与最大延时可通过 `AIOPS_TRIAGE_QUOTA_RETRY_*` 配置），达到上限
  后保留最后错误并升级人工；其他类型失败立即升级人工；每个路由的输出仍必须
  通过相同 Schema、Action 白名单、风险策略与人工审批。

Contracts added by this draft:

| Surface | Contract | Notes |
| --- | --- | --- |
| 自动分诊 Worker | `python -m aiops.triage_worker [--once]` / `aiops-triage-worker` | 主机侧守护进程；SQLite 状态与重试；可选 `[triage]` 依赖 |
| AI 输出扩展 | `proposed_params`（可选对象） | 需通过本地注册 Action 的 JSON Schema；用于可自动执行或绑定审批 |
| 处理方向 | `POST /api/v1/incidents/{id}/guidance` + Incident `triage_guidance` | 脱敏保存、幂等 request_id、`operator_guidance` 事件、旧待审批 superseded |
| 飞书群触发 | `POST /api/v1/feishu/events` + `feishu_message_receipts` | 飞书事件验证/解密、白名单、按 message_id 去重、创建 Incident、线程回复 |
| 模型路由兜底 | `AIOPS_DSH_PI_FALLBACK_MODELS` + `DshPiSdkClient.fallback_routes` | provider/model 依次切换、SDK turn/end 失败分类、额度/限流有界退避重试、末次错误升级 |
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
  验证：SDK 路由 fallback、额度/限流退避重试、配置解析与 Worker 测试。

## Reliable execution closure: jobs, alert lifecycle, SSH pinning, watchdog (draft, TASK-042)

Status: approved — repository owner explicit instruction in session (2026-12-25). Original note: — owner instruction 2026-12-24: 按评审修订稿优先级顺序实现 P0
闭环能力（Job 派发、告警生命周期、SSH 主机指纹、Watchdog）。自选执行通道
以 Job 派发与主机侧拉取为主路径，StackStorm 保留可选兼容回调。

- REQ-024 支持统一 Job 派发与租约：人工审批通过、AI 低风险自动修复、确定性
  Runbook 路由与手动操作统一生成 Job；Job 进入队列、租约认领、续约、超时回收、
  取消与结果回传；主机侧 Worker 通过出向 HTTPS 认领本机 Job 并经 Action Wrapper
  执行；多 Worker 不重复执行有效租约下的 Job。
- REQ-025 支持告警生命周期治理：`(source, fingerprint)` 唯一性仅约束活跃
  Incident；监控源 `resolved` 事件按 fingerprint 关闭活跃 Incident；维护静默窗
  匹配的告警被抑制；声明式 Runbook 规则命中时先创建确定性修复 Job，失败后再
  进入 AI 分析。
- REQ-026 支持 SSH 主机指纹校验：Linux Runner 与 Machine Router 使用严格主机
  密钥策略并加载 known_hosts，未验证主机密钥时失败关闭，禁止 `AutoAddPolicy`。
- REQ-027 支持控制面后台巡检：心跳超期机器自动生成失联 Incident；待审批过期
  自动标记过期并升级；长时间停滞在 `AI_ANALYZING`/`REMEDIATING` 的 Incident
  记录告警事件；巡检可配置启停。

Contracts added by this draft:

| Surface | Contract | Notes |
| --- | --- | --- |
| Job API | `POST /api/v1/jobs`, `GET /api/v1/jobs/{job_id}`, `GET /api/v1/jobs` | 创建/查询 Job；审批、诊断、Runbook 路由自动入队 |
| 机器拉取 Job API | `POST /api/v1/machines/{machine_id}/jobs/claim`, `POST /api/v1/jobs/{job_id}/heartbeat`, `POST /api/v1/jobs/{job_id}/complete`, `POST /api/v1/jobs/{job_id}/fail`, `POST /api/v1/jobs/{job_id}/cancel` | 租约令牌只在认领响应返回一次，服务端仅存摘要 |
| 维护窗口 API | `POST/GET/DELETE /api/v1/maintenance-windows` | 按机器/服务/告警名与时间窗抑制告警 |
| Runbook 规则 | `AIOPS_RUNBOOK_RULES_PATH`（YAML/JSON） | 按告警名/标签/服务匹配先执行的确定性 Action |
| Watchdog | `AIOPS_WATCHDOG_ENABLED`, `AIOPS_WATCHDOG_INTERVAL_SECONDS`, `POST /api/v1/watchdog/run` | 离线机器/审批过期/停滞 Incident 巡检 |
| SSH 主机指纹 | `AIOPS_SSH_KNOWN_HOSTS` | 严格校验主机密钥，未配置时失败关闭 |

Acceptance conditions added:

- AC-24: 审批通过或低风险自动修复产生的动作会进入 Job 队列并由本机 Worker 认领
  执行；执行结果回写 Incident 状态与时间线；租约过期可回收，多 Worker 不重复
  执行；未配置 StackStorm 时审批后仍可执行。— 验证：Job API、租约并发、
  Worker 与 Incident 流程测试。
- AC-25: 已关闭 Incident 后相同 fingerprint 再次告警会创建新 Incident；`resolved`
  事件关闭活跃 Incident；维护窗口内告警被抑制；Runbook 规则命中时创建确定性
  Job 并在失败后进入 AI。— 验证：去重/resolved/维护窗/Runbook 路由测试与迁移。
- AC-26: SSH Runner 与 Machine Router 使用 `RejectPolicy` 加载 known_hosts，
  主机密钥校验失败时拒绝连接，代码中不存在 `AutoAddPolicy`。— 验证：Runner
  单元测试与源码负向断言。
- AC-27: Watchdog 对离线机器创建失联 Incident、对过期审批升级、对停滞 Incident
  记录告警事件；重复运行幂等不刷重复事件/Incident。— 验证：Watchdog 单元测试
  与 API 测试。

## Full-lifecycle operations and governance modules (draft, TASK-043)

Status: approved — repository owner explicit instruction in session (2026-12-25). Original note: — owner instruction 2026-12-24: 按修订路线图继续实现 P1 全生命周期
运维模块与 P2 规模化治理能力，保持既有零信任边界与人工审批规则。

- REQ-028 支持诊断上下文自动采集：主机侧 Worker 在调用 AI 前按目标类型使用固定
  argv 只读模板采集 Linux/Docker/Kubernetes 系统状态与服务/容器日志，经脱敏与
  字节上限裁剪后注入 AI 上下文；默认关闭，可由配置启用，收集失败不阻断分诊。
- REQ-029 支持轻量资产/服务目录与配置漂移：盘点报告可上报运行服务、监听端口、
  容器、TLS 证书与服务依赖；控制面提供资产目录、服务聚合与快照间目录漂移查询。
- REQ-030 支持集中式定时运维与批量发布：声明式 Cron 调度将到期操作转为 Job；
  批量发布支持金丝雀单机验证、分批放量、健康检查成功推进与失败自动熔断/取消。
- REQ-031 支持变更记录与回滚配对：统一记录平台/部署/脚本变更并支持按 Incident
  故障前时间窗自动关联相关变更；高危写 Action（含 manifest 脚本）必须声明
  `rollback_action`（及可选 pre/post check 元数据），未声明时执行/加载被拒绝。
- REQ-032 支持知识库与复盘闭环：Incident 关闭后可生成包含时间线、AI 诊断、
  人工 direction 与最终解法的复盘草稿；经管理员审核后沉淀为知识条目，自动分诊
  Worker 在 AI 上下文注入已审核的同服务/告警知识（只读、脱敏）。
- REQ-033 支持密钥引用元数据登记与破窗访问审计：只登记 Secret 的引用名称、
  后端、负责人与到期/轮换时间，不存储或返回 Secret 值；破窗请求需不同管理员
  双人审批、到期失效、使用与撤销均写平台审计。
- REQ-034 支持平台可观测性指标扩展：Metrics 增加直方图分桶（如 Incident 关闭
  耗时、AI 诊断延迟、审批等待、Job 执行耗时），并进一步拆分控制面模块。

Contracts added by this draft:

| Surface | Contract | Notes |
| --- | --- | --- |
| 诊断上下文 | `AIOPS_DIAGNOSTIC_CONTEXT_ENABLED` 等配置 + `DiagnosticContextCollector` | 固定 argv 只读模板、脱敏裁剪后进入 AI 上下文 `diagnostic_context` |
| 资产目录 API | `GET /api/v1/catalog/assets`, `GET /api/v1/catalog/services`, `GET /api/v1/catalog/machines/{id}/drift` | 基于机器盘点报告与快照的资产/服务聚合和漂移 |
| 定时/批量 API | `POST/GET/DELETE /api/v1/schedules`, `POST /api/v1/schedules/run-due`, `POST/GET /api/v1/rollouts/{id}`, `advance`, `cancel` | Cron→Job；金丝雀/分批/熔断 |
| 变更 API | `POST/GET /api/v1/changes`, `GET /api/v1/incidents/{id}/changes` | 变更记录与 Incident 前 N 分钟关联 |
| 知识库 API | `POST/GET /api/v1/knowledge`, `POST /api/v1/knowledge/{id}/approve`, `POST /api/v1/incidents/{id}/postmortem` | 复盘草稿、管理员审核、已审核知识注入 AI |
| 密钥/破窗 API | `POST/GET/DELETE /api/v1/secrets/references`, `POST/GET /api/v1/break-glass` + `approve/use/revoke` | 仅元数据；破窗双人审批与审计 |

Acceptance conditions added:

- AC-28: 启用诊断上下文采集时，AI 上下文包含脱敏且大小受限的只读采集结果；默认
  关闭时不额外执行命令；采集失败不阻断分诊。— 验证：Collector 与 Worker 测试。
- AC-29: 机器盘点可上报目录字段；资产/服务目录接口可查询，目录漂移能检出新增/
  移除/变更的服务、端口、容器、证书与依赖。— 验证：目录 API 与快照测试。
- AC-30: 到期 Cron 调度生成 Job 并推进下次运行时间；批量发布首批发单台金丝雀，
  成功后推进下一批，任一 Job 失败时后续批次不再执行并标记失败。— 验证：调度与
  批量发布 API 测试。
- AC-31: Incident 可关联故障前时间窗内相关变更；高危写 Action 缺少回滚配对时
  被拒绝，manifest 高危写 Action 加载时校验配对声明。— 验证：变更关联与 Wrapper
  正负向测试。
- AC-32: 关闭 Incident 可生成并幂等返回复盘草稿；管理员审核后知识条目变为
  approved 并可按服务/告警检索，Worker 仅注入 approved 知识。— 验证：知识库 API、
  Postmortem 与 Worker 上下文测试。
- AC-33: 密钥引用 API 只返回元数据且不保存值；破窗请求需不同管理员审批，重复
  审批/自审批/过期被拒绝，请求/审批/使用/撤销均写平台审计。— 验证：密钥与破窗
  正负向 API 测试。
- AC-34: `/metrics` 输出 Prometheus 直方图分桶与 sum/count；事件指标覆盖 Incident
  关闭耗时、AI 诊断延迟、审批等待与 Job 执行耗时。— 验证：Metrics 单元测试与
  现有指标接口测试。

## Realtime Dashboard stream and operational telemetry (draft, TASK-044)

Status: approved — repository owner explicit instruction in session (2026-12-25). Original note: — owner instruction 2026-12-24: 继续补齐 Dashboard 实时刷新、任务
执行日志流与运维效能/LLM 遥测指标。

- REQ-035 支持 Job 执行日志流：Job 创建、认领、租约回收、完成、失败与取消时
  记录结构化日志（级别、消息、数据、时间）；持有有效租约的 Worker 可追加执行
  日志；提供按 Job 与按 Incident 查询的日志游标接口，并严格限制 machine_scope。
- REQ-036 支持 Dashboard 实时事件流：提供认证的 SSE `/api/v1/events/stream`，
  增量推送 `incident_event`、`job`、`job_log` 事件，支持 `since`/`Last-Event-ID`、
  `once`、`lookback_seconds`、`max_seconds`、`incident_id`/`machine_id` 过滤和
  machine_scope 隔离；Dashboard 在登录后建立 EventSource 连接、自动重连并防抖
  刷新当前页面，Incident 详情展示任务执行日志。
- REQ-037 支持运维效能与 AI/LLM 遥测：记录告警检测延迟直方图（MTTD 输入）、
  Incident 关闭结果计数（自动恢复/自动健康检查/人工关闭/回调关闭）、AI 建议
  采纳/拒绝/被指导替代计数；SDK 诊断记录最后路由、是否使用 fallback 与 token
  用量，Worker 周期摘要输出 AI 调用/fallback/错误/token 汇总。

Contracts added by this draft:

| Surface | Contract | Notes |
| --- | --- | --- |
| Job 日志 API | `GET/POST /api/v1/jobs/{job_id}/logs`, `GET /api/v1/incidents/{incident_id}/job-logs` | `after_id`/`limit` 游标；Worker 追加需有效租约令牌；日志脱敏 |
| 实时事件流 | `GET /api/v1/events/stream`（`text/event-stream`） | `once`、`since`、`Last-Event-ID`、`lookback_seconds`、`max_seconds`、`incident_id`、`machine_id`；机器范围隔离 |
| Dashboard 实时状态 | `#realtime-status`, `#job-logs`, EventSource | 登录后自动连接；与页面刷新防抖联动；Incident 详情显示任务日志 |
| 运维/AI 指标 | `aiops_incident_detection_seconds`, `aiops_incidents_closed_total`, `aiops_ai_suggestions_total` | 直方图/带 outcome 计数；Worker 摘要含 `ai_calls`/`ai_fallbacks`/`ai_tokens_*`/`ai_last_route` |

Acceptance conditions added:

- AC-35: Job 生命周期与 Worker 追加日志可按 Job/Incident 查询；错误租约令牌拒绝；
  日志脱敏且限制长度；SSE 一次性/增量模式可收到 Incident 事件、Job 状态与
  Job 日志事件并支持游标与机器范围过滤。— 验证：日志 API、SSE 与权限测试。
- AC-36: Dashboard Incident 详情展示任务执行日志，登录后建立 SSE 连接并显示
  实时连接状态；事件到达时刷新当前视图；静态检查与浏览器流程保持通过。— 验证：
  前端 JS 语法/节点测试与 Dashboard 浏览器测试。
- AC-37: `/metrics` 暴露告警检测延迟直方图、关闭结果计数与 AI 建议计数；
  SDK fallback 调用记录 `last_route`/`last_fallback_used`/`last_usage`，Worker
  摘要汇总 AI 调用与 token 用量。— 验证：指标、SDK 遥测与 Worker 测试。

## Feishu interactive approval cards (draft, TASK-045)

Status: approved — repository owner explicit instruction in session (2026-12-25). Original note: — owner instruction 2026-12-24: 继续下一任务，补齐飞书交互式审批卡片
与卡片回调闭环（ChatOps）。

- REQ-038 支持飞书交互式审批卡片：`AIOPS_FEISHU_APPROVAL_CARDS_ENABLED=true` 时，
  自动分诊 Worker 对 `AWAITING_HUMAN` 待审批通过飞书应用机器人向指定 Chat 发送
  interactive card（不再走 notification-hub 文本通知）；卡片展示 Incident/告警/
  目标/等级/动作/参数摘要/AI 摘要/过期时间与 Dashboard 链接，按钮 `value` 绑定
  `kind=approval_card`、`decision=approve|reject`、`incident_id`、`approval_id`、
  `approved_action`、`approved_params_hash`；发送失败写入 Worker 本地状态并重试。
- REQ-039 支持飞书卡片 action 回调：`POST /api/v1/feishu/events` 接收
  `card.action.trigger` v2 事件与旧版字段载荷，校验 Verification Token/Encrypt Key
  签名/加密与 Chat/Sender 白名单；只接受 `kind=approval_card` 且带完整绑定字段的
  approve/reject 动作，通过既有 Incident API 的审批状态机、参数哈希绑定与过期
  校验完成审批/拒绝，操作者记为 `feishu:<open_id>`，不视为平台账号认证；不合法
  动作返回 JSON toast 错误且不改变 Incident 状态。

Contracts added by this draft:

| Surface | Contract | Notes |
| --- | --- | --- |
| 飞书审批卡片配置 | `AIOPS_FEISHU_APPROVAL_CARDS_ENABLED`, `AIOPS_FEISHU_APPROVAL_CHAT_ID` | 默认关闭；启用时 Worker 直接调用飞书 Open API 发送 interactive card |
| 卡片结构 | `build_approval_card` / `FeishuClient.send_card` | buttons 绑定审批参数摘要、Incident/approval ID 与 Dashboard 多端链接 |
| 卡片回调 | `POST /api/v1/feishu/events` 的 `card.action.trigger` / legacy payload | token/签名/白名单校验；`handle_feishu_card_action`；响应含 `accepted`/`toast` |

Acceptance conditions added:

- AC-38: 启用卡片后，待审批触发飞书 interactive card 发送，卡片按钮携带正确绑定值
  与 Dashboard 链接；发送失败保持 `notify_approval` 状态重试且不退化发送 hub 文本。
  — 验证：卡片构造、发送 HTTP 与 Worker 重试测试。
- AC-39: v2 与旧版卡片回调均可批准/拒绝，审批记录操作者为 `feishu:<open_id>`，
  Incident 状态按既有状态机推进/升级；非白名单发送者、非法 token、错误动作类别或
  绑定不匹配被忽略/返回错误 toast 且不改变状态。— 验证：Feishu 卡片回调 API 与
  既有 Feishu 事件/审批测试。

## Dashboard data overview panel (TASK-048)

Status: approved — repository owner explicit instruction in session (2026-12-26).

- REQ-040 支持 Dashboard 数据面板：新增认证接口
  `GET /api/v1/dashboard/overview`，按调用者 `machine_scope` 聚合：
  运维健康度（Incident 状态分布与 7 天趋势、待处理/过期审批、机器在线/心跳与
  盘点/runtime/凭据发现、Job 状态与近 24 小时失败）；性能资源（AI 诊断、任务
  执行、审批等待、告警检测、故障关闭与任务队列等待的 P95/均值/样本数，以及 API
  进程 RSS、累计 CPU、运行时长和数据库健康）；Agent 使用情况（机器 Agent 在线、
  心跳、盘点、runtime、凭据发现和脚本计数；AI 分诊 Agent 累计诊断、近 30 天诊断
  事件、provider/agent、建议动作、风险等级、需人工复核、AI 建议审批结果及 AI
  来源 Job）。Dashboard 新增 `/dashboard/overview/` 页面和导航入口，展示上述数据，
  支持手动刷新与既有 SSE 防抖刷新。

Contracts added by this task:

| Surface | Contract | Notes |
| --- | --- | --- |
| 数据面板聚合 API | `GET /api/v1/dashboard/overview` | 认证访问；返回 `health`、`performance`、`agents`、`scope`；按 `machine_scope` 过滤 |
| 数据面板页面 | `/dashboard/overview/` + `data-page="overview"` | 只读聚合视图；无页面 Token 输入、无 `innerHTML` |

Acceptance conditions added:

- AC-48: `GET /api/v1/dashboard/overview` 未认证被拒绝；认证/admin 可读取聚合数据，
  受限 Token 仅返回 `machine_scope` 内机器、Incident、审批、Job、AI 使用与性能
  样本；响应包含运维健康度、P95 延迟、API 进程资源和机器/AI Agent 使用字段。—
  验证：`tests/test_pack_and_dashboard.py::test_dashboard_overview_api_aggregates_health_performance_and_agents`、
  `test_dashboard_overview_applies_machine_scope`。
- AC-49: Dashboard `/dashboard/overview/` 页面可被认证用户访问，侧栏新增“数据面板”
  导航；页面渲染健康状态、状态分布/趋势、性能资源、任务分布、机器 Agent 表和 AI
  Agent 使用区块，并通过既有前端静态约束（无 Token 字样、无 innerHTML）。— 验证：
  静态页面/JS 测试与可选浏览器 E2E 流程。

## 飞书事件对话与修复反馈（TASK-050）

设计复核见 [TASK-050](docs/plans/TASK-050-feishu-incident-conversation.md)，未获发布审批。

- REQ-041 延续 REQ-022。已关联的飞书群消息可向同一 Incident 提交处理方向。
  消息按群和事件绑定，拒绝越权、冲突及失效引用，不按最后一次告警猜测上下文。
  同一消息重投不得产生第二次分诊。原卡片的批准和拒绝仍按 REQ-039 校验。
- REQ-042 平台携带有限的脱敏历史供 Agent 参考。新一轮提示替代待审动作。
  Worker 向原诊断接口回传 `guidance_request_id`，无提示时传空字符串。
  服务端在业务层核对轮次，移除此字段后执行原模型输出校验，旧版调用可省略。
- REQ-043 分诊 Worker 完成自动或批准后的修复 Job，核实事件自动关闭后，
  通过原渠道反馈动作和验证结果。仅有执行成功时必须说明尚无独立健康证据。
  重发通知不得重跑动作。

| 验收条件 | 本地验证 |
| --- | --- |
| AC-52 群内多轮追问、重复消息、跨群拒绝、审批卡失效和新卡审批 | 飞书事件和卡片测试 |
| AC-53 历史有界、迟到诊断不派发任务 | 对话上下文和诊断接口测试 |
| AC-54 自动恢复及动作完成可区分，回执失败可重试 | Worker 反馈和飞书模拟集成测试 |

关联契约见 [飞书运维说明](docs/operations.md#continue-an-incident-in-feishu)。
`POST /api/v1/incidents/{incident_id}/feishu-thread` 仅允许已认证的服务令牌，
按机器范围检查。请求含 `chat_id` 和 `message_id`，目标群须与显式配置一致且在白名单。
同一消息重复关联同一事件幂等，关联冲突返回 409。卡片发送成功后关联失败仅记警告，
仍可通过群内新消息显式指定事件编号。机器事件追问要求明确的审批群和用户白名单。

## Network security attack prevention and monitoring (TASK-052)

Design status: approved (repository owner explicit instruction in session, 2026-12-27; signed EPE approval records).
Design record: [ADR-008](docs/plans/implementation/08-decisions/ADR-008-network-security-module.md)、
[MOD-NETSEC](docs/plans/implementation/modules/MOD-NETSEC.md)、
[TASK-052](docs/plans/TASK-052-network-security-module.md)。

- REQ-044 新增 `MOD-NETSEC` 网络安全领域服务：提供带 Webhook Token 的网络攻击
  告警接入（`POST /api/v1/webhooks/network-security`）与认证 operator 手工/API
  录入（`POST /api/v1/network-security/events`）。事件字段白名单、输入大小/批次
  限制、IP/端口/严重度/处置校验与 `details` 脱敏；按稳定 fingerprint 幂等去重并
  累计 `occurrences`。高危（critical/high）新事件默认创建并关联
  `source=network-security` 的 Incident，重复投递不重复创建；不自动阻断主机。
- REQ-045 网络攻击事件支持分页/过滤查询（severity/status/sensor/source/
  machine/from/to）与机器范围隔离；事件状态机为
  `open -> acknowledged/mitigated -> closed/false_positive`，非法/终态流转与
  越权操作被拒绝，状态变更、名单创建/批准/撤销均写平台审计。
- REQ-046 复用机器盘点上报：新增 `firewall_rules`/`network_firewall_rules` 顶层
  字段并纳入既有目录与快照漂移；`/api/v1/network-security/exposure`、
  `/exposure/{machine_id}`、`/findings` 与
  `/machines/{machine_id}/drift` 返回监听端口/服务/证书/防火墙规则暴露面、网络
  漂移与风险发现（非回环监听高危端口、过期/30 天内到期证书、任意来源放行高危
  端口或全部端口的防火墙规则），支持机器范围与分页。
- REQ-047 提供受控预防封禁名单（`network_block_rules`）：operator 提议
  IP/CIDR，admin 批准/撤销，支持到期 `expired` 有效状态，拒绝 IPv4 /8 以下或
  IPv6 /16 以下的超大网段、重复活跃条目与过去时间；响应明确
  `enforcement=requires_registered_action_job`，实际封禁必须通过已注册 Action 与
  Job/人工审批执行，平台不自动修改主机防火墙。`GET /api/v1/network-security/
  overview` 聚合事件、名单与暴露发现计数/安全状态；Dashboard 新增
  `/dashboard/network-security/` 页面与侧栏“网络安全”。

Contracts added by this task:

| Surface | Contract | Notes |
| --- | --- | --- |
| 网络攻击事件 | `POST /api/v1/network-security/events`、`POST /api/v1/webhooks/network-security` | Webhook Token / operator；字段白名单、校验、脱敏、fingerprint 去重与 Incident 关联 |
| 事件查询处置 | `GET /api/v1/network-security/events`、`GET /events/{id}`、`POST /events/{id}/status` | 分页/过滤、`machine_scope`、状态机与平台审计 |
| 暴露面与发现 | `GET /api/v1/network-security/exposure`、`/exposure/{machine_id}`、`/findings` | 基于最新盘点；风险发现支持 severity/kind/machine 过滤与分页 |
| 网络漂移 | `GET /api/v1/network-security/machines/{machine_id}/drift` | 监听端口/服务/证书/防火墙规则快照差异 |
| 预防封禁名单 | `POST/GET /api/v1/network-security/blocklist`、`GET /blocklist/{id}`、`POST /blocklist/{id}/approve|revoke` | 提议/批准/撤销/到期；`enforcement` 仅说明，不执行防火墙 |
| 安全聚合 | `GET /api/v1/network-security/overview` | 事件/名单/暴露发现计数与综合状态；按 `machine_scope` 过滤 |
| Dashboard 页面 | `/dashboard/network-security/` + `data-page="network-security"` | 总览、手工事件、封禁名单、风险发现、暴露面与漂移；无页面 Token、无 `innerHTML` |

Acceptance conditions added:

- AC-55: Webhook（Webhook Token）与 operator 手工/API 可记录网络攻击监控事件；
  字段白名单、IP/端口/大小/批次校验与 `details` 脱敏生效；同 fingerprint 重复
  投递返回 duplicate 并累计 `occurrences`；高/危新事件默认创建并关联
  `source=network-security` 的 Incident，重复事件不重复创建；无效输入被拒绝。
  — 验证：`tests/test_network_security.py`。
- AC-56: 网络事件查询与状态流转支持分页/过滤、`machine_scope` 限制；状态遵守
  `open -> acknowledged/mitigated -> closed/false_positive`，非法/终态流转被拒绝，
  状态变更与名单操作写平台审计。— 验证：事件状态机、范围与审计测试。
- AC-57: 盘点 `firewall_rules`（及别名）参与目录与快照漂移；网络暴露面、发现与
  漂移 API 返回监听端口/服务/证书/防火墙规则、公网高危端口/证书临期或过期/
  任意来源放行高危或全部端口规则与漂移，支持分页与机器范围。— 验证：
  `test_network_security_exposure_findings_firewall_and_drift`。
- AC-58: 封禁名单仅 operator 提议、admin 批准/撤销；校验 IP/CIDR、拒绝超大网段
  与重复/过期时间冲突，提供 `expired` 有效状态与 `enforcement` 边界；总览聚合
  事件/名单/暴露发现计数。— 验证：封禁名单与总览/范围测试。
- AC-59: Dashboard `/dashboard/network-security/` 与侧栏“网络安全”入口可访问，
  展示总览、事件、名单、发现、暴露面与漂移，满足无 Token 字样/无 `innerHTML`/
  无 storage 静态约束；迁移 `0014_network_security.sql` 幂等且表覆盖与 ORM
  一致。— 验证：`tests/test_pack_and_dashboard.py`、
  `tests/test_migration_baseline.py`。

## Dashboard module entry summaries and detail subpaths (TASK-053)

Design status: reviewed (awaiting repository owner approval; implemented by explicit owner session request, 2026-12-27).
Design record: [TASK-053](docs/plans/TASK-053-module-dashboard-entries.md)、
[COMP-INCIDENT-DASHBOARD](docs/plans/implementation/04-components/dashboard.md)。

- REQ-048 新增 Dashboard 模块汇总 API：`GET /api/v1/dashboard/incidents/summary`
  （总数、活跃、状态/严重度分布、7 天趋势、高发服务 Top 5）、
  `GET /api/v1/dashboard/machines/summary`（总数/启用/在线离线注册、状态/
  传输/环境分布、盘点与 Runtime 健康度、凭据发现计数）、
  `GET /api/v1/dashboard/users/summary`（仅 admin：用户总数/启用/角色/机器
  范围/访问凭据状态）、`GET /api/v1/dashboard/audit/summary`（事件总数/近 24
  小时、阶段/事件类型/操作者 Top 分布、7 天趋势）；均按调用者 `machine_scope`
  过滤（users 汇总不按机器范围），认证与权限沿用现有会话/Token 规则。
  `GET /api/v1/network-security/overview` 扩展事件 7 天趋势、Top 源 IP 与 Top
  事件类型字段供网络安全入口图表使用。
- REQ-049 Dashboard 各模块入口页（`/dashboard/incidents/`、`/dashboard/machines/`、
  `/dashboard/network-security/`、`/dashboard/users/`、`/dashboard/audit/`）
  只展示关键统计学指标（KPI 卡片）与可视化图表（状态/严重度/类型/环境分布
  条形图、单/双系列 7 天趋势图）及子路径入口卡片，不放置明细表格、筛选表单
  或录入/处置表单；详细列表、注册/创建表单、过滤分页、事件处置、封禁审批、
  暴露发现与漂移、用户管理与平台审计、审计事件查询迁移到子路径
  `/dashboard/incidents/list/`、`/dashboard/machines/list/`、
  `/dashboard/network-security/events/`、`/blocklist/`、`/exposure/`、
  `/dashboard/users/manage/`、`/dashboard/audit/events/`。既有
  `/dashboard/incidents/{id}`、`/dashboard/machines/{id}` 及其分区路由与
  legacy `#incident/{id}` 重定向保持不变；`incidents/list` 与 `machines/list`
  显式路由优先于 `{id}` 动态详情路由。

Contracts added by this task:

| Surface | Contract | Notes |
| --- | --- | --- |
| 模块汇总 API | `GET /api/v1/dashboard/{incidents,machines,users,audit}/summary` | 认证访问；users 仅 admin；返回 KPI/分布/趋势字段；按 `machine_scope` 过滤 |
| 网络概览扩展 | `GET /api/v1/network-security/overview` | `events.trend`（7 天）、`events.top_sources`、`events.top_event_types` 为可选新增字段 |
| 模块入口页 | `/dashboard/incidents/`、`/machines/`、`/network-security/`、`/users/`、`/audit/` | 仅 KPI 卡片、图表与子路径入口卡片；`data-page` 区分入口 |
| 模块详情子路径 | `/dashboard/incidents/list/`、`/machines/list/`、`/network-security/events/`、`/network-security/blocklist/`、`/network-security/exposure/`、`/users/manage/`、`/audit/events/` | 保留原有表格/筛选/分页/表单/处置与权限；既有详情路由不变 |

Acceptance conditions added:

- AC-60: 模块汇总 API 与网络概览扩展返回统计指标、分布与 7 天趋势，未认证
  被拒绝，受限用户仅返回 `machine_scope` 内数据，users 汇总仅 admin 可访问。
  — 验证：`tests/test_dashboard_modules.py`、`tests/test_network_security.py`。
- AC-61: 各模块入口页只展示 KPI 指标卡、可视化图表与子路径入口链接，不包含
  明细表格/表单；网络入口不包含事件/封禁/暴露明细表。— 验证：
  `tests/test_pack_and_dashboard.py` 静态断言与可选浏览器 E2E。
- AC-62: 详细列表/表单/处置移到子路径并保留分页、筛选、管理员校验与机器范围；
  冲突的 `incidents/list`、`machines/list` 路由优先于动态详情路由，原有详情
  与 legacy 重定向测试保持通过。— 验证：静态页面/API 测试与
  `tests/test_dashboard_browser.py` 流程更新。
- AC-63: 全量 pytest、JS 语法与文档检查通过并登记 EPE 记录；不新增数据库模型/
  迁移，不改变认证、审批与执行边界。— 验证：下方 Verification 表。

## SSH hardware resource monitoring and daily network attack/block statistics (TASK-054)

Design status: reviewed (implemented by explicit owner session request, 2026-12-28).
Design record: [ADR-009](docs/plans/implementation/08-decisions/ADR-009-ssh-hardware-and-network-monitoring.md)、
[TASK-054](docs/plans/TASK-054-ssh-hardware-resource-monitoring.md)、
[COMP-SSH-MONITORING](docs/plans/implementation/04-components/ssh-monitoring.md)。

- REQ-050 机器硬件资源监控：新增 `machine_resource_snapshots` 持久化
  CPU 使用率/load/核数、内存与 swap、根分区磁盘、可选 GPU 设备（型号/显存/
  利用率/温度）、非回环网络接口收发计数、uptime 与主机/内核信息；提供
  `POST /api/v1/machines/{machine_id}/resources`（operator，白名单 Schema、
  幂等、写平台审计）与 `GET /api/v1/machines/{machine_id}/resources`
  （最新/历史与网络速率，遵循 `machine_scope`）。`GET /api/v1/dashboard/
  machines/summary` 增加 `resources` 汇总供 Dashboard 机器中心与详情展示。
- REQ-051 只读 SSH 采集器 `aiops-ssh-monitor`：读取 `AIOPS_MACHINE_REGISTRY`，
  对 `local` 机器运行本地固定命令、对 `ssh` 机器通过系统 OpenSSH 客户端
  （`BatchMode=yes` + `StrictHostKeyChecking=yes`，可选
  `AIOPS_SSH_KNOWN_HOSTS`、`ssh_key_env`/`AIOPS_SSH_KEY_PATH`）执行固定只读
  命令；不接收任意用户命令、不修改主机、不修改防火墙、不输出凭据；采集
  CPU/GPU/内存/磁盘/网络资源并上传资源快照。
- REQ-052 每日网络攻击拦截统计：采集器只读汇总最近 7 天 UFW
  BLOCK/DROP/REJECT 与 sshd 拒绝/失败登录记录，按 UTC 日生成
  `network_attack_daily_stats`（尝试数、拦截数、独立攻击源数、Top 来源、
  按类型/传感器/动作分布与来源 IP 列表）与有界 Top 聚合样本事件；
  `POST /api/v1/machines/{machine_id}/network-attacks`（operator，幂等）保存
  统计并聚合去重事件（`occurrences` 取最大、状态 `mitigated`、不自动创建
  Incident），`GET /api/v1/machines/{machine_id}/network-attacks` 与
  `GET /api/v1/network-security/attacks` 查询每日统计，
  `GET /api/v1/network-security/overview` 增加 `attacks` 今日/7 天拦截 KPI、
  每日趋势与 Top 来源/类型；平台仍不自动修改主机防火墙。

Contracts added by this task:

| Surface | Contract | Notes |
| --- | --- | --- |
| 硬件资源上报/查询 | `POST/GET /api/v1/machines/{machine_id}/resources` | operator 写入；白名单 Schema、幂等、审计；读取遵循 `machine_scope`；返回最新/历史与本次网络速率 |
| 机器资源汇总 | `GET /api/v1/dashboard/machines/summary` → `resources` | 平均/最大 CPU、内存、磁盘、GPU 利用率与分页（按机器）最新资源项 |
| 每日攻击上报/查询 | `POST/GET /api/v1/machines/{machine_id}/network-attacks`、`GET /api/v1/network-security/attacks` | 按 `machine_id + day` 幂等聚合；返回今日/窗口 Trend、Top 来源/类型与每日明细 |
| 网络安全概览扩展 | `GET /api/v1/network-security/overview` → `attacks` | 今日尝试/拦截/独立攻击源、7 天趋势、Top 来源与类型 |
| SSH 采集器 | `aiops-ssh-monitor`（`python -m aiops.workers.monitoring_collector`） | 固定只读命令、严格主机指纹、local/SSH 传输、Bearer 上传、脱敏输出 |
| Dashboard 页面 | `/dashboard/machines/`、`/dashboard/machines/{id}/resources`、`/dashboard/network-security/`、`/dashboard/network-security/events/` | 资源 KPI/图表/机器资源分区、今日/7 天攻击拦截 KPI/趋势与每日攻击统计表；无 Token 字样、无 `innerHTML`、无 storage |

Acceptance conditions added:

- AC-64: `POST /api/v1/machines/{machine_id}/resources` 校验白名单字段/范围并
  幂等保存资源快照；查询返回最新/历史与网络速率；机器汇总返回 `resources`
  指标；写入写平台审计、读取遵循 `machine_scope`；迁移 `0015_monitoring.sql`
  幂等且与 ORM 表覆盖一致。— 验证：`tests/test_monitoring.py`、
  `tests/test_migration_baseline.py`。
- AC-65: `POST /api/v1/machines/{machine_id}/network-attacks` 幂等写入每日统计
  并聚合去重样本事件（`occurrences` 取最大值、状态 `mitigated`、不自动创建
  Incident）；`GET /api/v1/network-security/attacks` 与网络安全 `overview`
  返回今日/7 天拦截数、独立攻击源数、趋势与 Top 来源/类型并遵循
  `machine_scope`。— 验证：`tests/test_monitoring.py`、
  `tests/test_network_security.py`。
- AC-66: `aiops-ssh-monitor` 经 local/SSH 执行固定只读命令采集资源与 UFW/sshd
  日志，严格校验 known_hosts、过滤私有/回环来源、支持 ISO 与 syslog 时间格式、
  生成规范化负载并上传，不执行用户命令/不修改主机/不输出凭据。—
  验证：`tests/test_ssh_monitor.py`。
- AC-67: Dashboard 机器中心展示资源 KPI/图表、机器详情新增“硬件资源”分区、
  网络安全入口展示今日/近 7 天攻击拦截 KPI/趋势、事件子页展示每日攻击统计表，
  保持无 Token 字样/无 `innerHTML`/无 storage；全量 pytest、JS 语法与文档检查
  通过并登记 EPE 记录。— 验证：`tests/test_pack_and_dashboard.py`、
  `tests/test_dashboard_modules.py`、下方 Verification 表。

## Dashboard user stories and information discoverability (TASK-055)

Design status: approved (repository owner explicit instruction in session, 2026-12-29: 批准; signed EPE approval records).
Design record: [TASK-055](docs/plans/TASK-055-dashboard-user-stories-ux.md)、
[Dashboard 用户故事](docs/USER_STORIES.md)、
[COMP-INCIDENT-DASHBOARD](docs/plans/implementation/04-components/dashboard.md)。

- REQ-053 建立覆盖登录、数据面板、故障事件、故障处置审批、机器中心与单机详情、
  网络安全、用户权限、审计及跨模块可用性的 Dashboard 用户故事与验收基线
  （`docs/USER_STORIES.md`），每个故事关联角色、验收条件与页面路由。
- REQ-054 优化机器信息可发现性：机器中心顶部提供“查看机器列表与详情”主入口，
  并在首屏展示“机器快捷入口”卡片（优先需关注机器、风险摘要与“查看详情”）；
  机器列表每行提供显式“查看详情”；机器详情首屏展示身份/心跳摘要、健康关注项
  与 7 个信息导航卡片（脚本盘点、Runtime 未覆盖、凭据扫描、不可读与重复组、
  盘点历史与差异、硬件资源、Actions）及分区计数；脚本盘点使用中文筛选标签并
  支持清除筛选；机器详情提供“返回机器列表”和“机器中心概览”入口。
- REQ-055 各模块入口页顶部提供直达子路径的主入口（故障事件列表、机器列表、
  网络安全子页、用户管理、审计事件），数据面板机器 Agent 表增加显式“查看详情”
  列；保持入口页不新增明细表格/表单，不改变既有 API、认证、审批与执行边界，
  不引入页面 Token、`innerHTML` 或浏览器存储。

Contracts added by this task:

| Surface | Contract | Notes |
| --- | --- | --- |
| 用户故事基线 | `docs/USER_STORIES.md` | 角色、故事 ID、验收条件、路由映射与本次交互优化映射 |
| 机器发现入口 | `/dashboard/machines/`、`/dashboard/machines/list/`、`/dashboard/machines/{id}` | 顶部主入口、快捷入口卡片、显式“查看详情”、信息导航卡片与分区计数 |
| 模块入口快捷入口 | `/dashboard/incidents/`、`/network-security/`、`/users/`、`/audit/` | 顶部主入口链接；不替代既有子路径卡片 |

Acceptance conditions added:

- AC-68: `docs/USER_STORIES.md` 覆盖 E1–E10 角色故事、验收条件与路由映射，
  并明确本次机器详情可发现性优化对应关系。— 验证：文档链接/路径检查。
- AC-69: 机器中心展示顶部主入口与机器快捷入口卡片（含需关注排序、风险摘要、
  直达单机详情链接与无机器引导）；机器列表每行提供显式“查看详情”；机器详情
  展示身份/心跳摘要、健康关注项、7 个信息导航卡片、分区计数、中文脚本筛选与
  清除筛选，并保留全部分区深链与既有数据加载。— 验证：
  `tests/test_pack_and_dashboard.py`、`tests/test_dashboard_browser.py`。
- AC-70: 故障/机器/网络安全/用户/审计入口页提供顶部主入口；数据面板机器 Agent
  表提供“查看详情”列；新增前端代码保持无 Token 字样、无 `innerHTML`、无浏览器
  存储且不改变认证、审批与执行边界。— 验证：
  `tests/test_pack_and_dashboard.py`、`tests/test_dashboard_browser.py`。
- AC-71: 相关 pytest、浏览器 E2E、JS 语法与文档链接检查通过，并登记
  `TASK-055` / `CHANGE-055` 与 EPE 证据。— 验证：下方 Verification 表。

## Dashboard remaining UX iterations (TASK-056)

Design status: approved (repository owner explicit instruction in session, 2026-12-29: 批准; signed EPE approval records).
Design record: [TASK-056](docs/plans/TASK-056-dashboard-remaining-ux.md)、
[Dashboard 用户故事](docs/USER_STORIES.md)、
[COMP-INCIDENT-DASHBOARD](docs/plans/implementation/04-components/dashboard.md)。

- REQ-056 机器列表 API 与服务端筛选：`GET /api/v1/machines` 增加 `q`
  （Machine ID/名称/地址/环境/标签/别名关键字，<=200 字符）与 `status`
  （online/offline/registered/disabled）查询参数，与既有 `enabled`/`transport`/
  `environment`/`tag`、`limit`/`offset` 与 `machine_scope` 组合生效；非法状态
  返回校验错误。
- REQ-057 机器列表与快捷入口交互：机器中心快捷入口增加搜索与“仅看需关注”及
  清除筛选；机器列表增加筛选表单（关键字/状态/环境/传输/查询/清除），筛选
  与分页 offset 写入 URL query 并从 URL 恢复，注册成功清除筛选；带筛选/分页
  进入详情时通过安全校验的 `from` 参数保留返回链接与分区导航上下文。
- REQ-058 结构化快照差异与视觉回归：机器详情快照差异按计数变化、脚本新增/
  移除/状态/元数据、Manifest、Action 目录与 Runtime/凭据状态分组展示，区分
  首次上报、无变更、加载与错误状态；补充 200% 缩放等效 720px 视口、320px 与
  长 Machine ID/名称/路径无横向溢出回归。

Contracts added by this task:

| Surface | Contract | Notes |
| --- | --- | --- |
| 机器列表筛选 API | `GET /api/v1/machines?q=&status=&environment=&transport=&limit=&offset=` | `q` 最长 200；`status` 为 online/offline/registered/disabled；保持 `machine_scope` 与既有响应字段 |
| 机器列表 URL 状态 | `/dashboard/machines/list/?q=&status=&environment=&transport=&offset=` | 刷新/返回保留筛选与分页；详情链接以 `from` 携带可验证的列表上下文 |
| 快照差异展示 | `/dashboard/machines/{id}/history` → `#machine-diff` | 结构化分组；首次上报/无变更/加载/错误状态 |

Acceptance conditions added:

- AC-72: `GET /api/v1/machines` 支持 `q`/`status`/`environment`/`transport`
  组合筛选与分页，保持 `machine_scope` 与既有契约兼容；非法状态和超长 `q`
  返回校验错误。— 验证：`tests/test_machine_pagination.py`。
- AC-73: 机器列表筛选与分页写入 URL query 并恢复，注册成功清除筛选；机器
  中心快捷入口支持搜索与“仅看需关注”；带筛选/分页进入详情后返回链接和分区
  导航保留列表上下文。— 验证：`tests/test_pack_and_dashboard.py`、
  `tests/test_dashboard_browser.py`。
- AC-74: 机器详情快照差异渲染为结构化变更分组，区分首次上报/无变更/加载/
  错误状态且不展示原始 JSON。— 验证：`tests/test_dashboard_browser.py`。
- AC-75: 200% 缩放等效视口、320px 与长 Machine ID/名称/脚本路径无页面横向
  溢出；相关测试、JS 语法、文档检查与 EPE 门禁通过。— 验证：
  `tests/test_dashboard_browser.py`、下方 Verification 表。

## Dashboard state memory and rendering fixes (TASK-057)

Design status: reviewed (implemented by explicit owner session request, 2026-12-29).
Design record: [TASK-057](docs/plans/TASK-057-dashboard-state-memory-rendering.md)、
[Dashboard 用户故事](docs/USER_STORIES.md)、
[COMP-INCIDENT-DASHBOARD](docs/plans/implementation/04-components/dashboard.md)。

- REQ-059 页面返回记忆态：以 `history.state` 在滚动/离开页面时保存当前路径与
  滚动位置，在刷新、浏览器后退/前进与 pageshow 恢复时按同路径还原；列表进入
  详情时可通过 `from` 与 `_scroll` 携带列表筛选/分页/滚动上下文，详情返回链接
  与分区导航保留该上下文并在列表加载后清理 `_scroll`。不使用
  `localStorage`/`sessionStorage` 或页面 Token 存储。
- REQ-060 列表筛选/分页 URL 状态：Incident 列表、审计事件、网络事件、暴露发现
  与用户列表将筛选条件及分页 offset 写入 URL query 并在加载时恢复；注册/清除
  筛选、分页、刷新或返回时保持用户视图状态；从 Incident 列表进入详情时更新
  返回链接为“返回故障事件列表”并保留列表 query。
- REQ-061 前端渲染问题修复：修正网络安全入口刷新按钮 ID 绑定
  （`refresh-network-overview`）；修正 `.realtime-status` 引用未定义 CSS token；
  修正空数据库下网络安全 overview 未初始化 `status` 导致 500 的问题（无事件/
  发现/封禁/攻击时返回 `normal`）。

Contracts added by this task:

| Surface | Contract | Notes |
| --- | --- | --- |
| 页面记忆态 | URL query + `history.state`（`path`/`scrollY`）+ `from`/`_scroll` | 不引入浏览器持久化存储或 Token |
| 列表 URL 状态 | `/dashboard/incidents/list/?service=&status=&offset=`、`/dashboard/audit/events/?incident_id=&operator=&event_type=&stage=&offset=`、`/dashboard/network-security/events/?severity=&status=&sensor=&offset=`、`/dashboard/network-security/exposure/?severity=&offset=&exposure_offset=`、`/dashboard/users/manage/?offset=&audit_offset=` | 刷新/返回恢复筛选与分页 |
| 网络安全 overview | `GET /api/v1/network-security/overview` | 空库无数据返回 200 且 `status="normal"` |

Acceptance conditions added:

- AC-76: 页面滚动位置与返回上下文可恢复，列表筛选/分页写入 URL 并在返回或刷新
  后保持，且不使用 `localStorage`/`sessionStorage`。— 验证：
  `tests/test_dashboard_browser.py`、`tests/test_pack_and_dashboard.py`。
- AC-77: 故障列表/审计事件/网络事件/暴露发现/用户列表支持筛选与分页 URL 记忆；
  故障与机器详情返回保留列表上下文。— 验证：
  `tests/test_dashboard_browser.py`。
- AC-78: 修复网络入口刷新按钮绑定与未定义 CSS token 渲染问题，并修复空数据库
  网络安全 overview 500。— 验证：`tests/test_pack_and_dashboard.py`、
  `tests/test_network_security.py`、`tests/test_dashboard_browser.py`。
- AC-79: 相关前端/后端测试、浏览器 E2E、JS 语法、文档检查与 EPE 门禁通过。—
  验证：下方 Verification 表。

## Machine detail section state memory (TASK-058)

Design status: reviewed (implemented by explicit owner session request, 2027-01-02).
Design record: [TASK-058](docs/plans/TASK-058-machine-detail-state-memory.md)、
[Dashboard 用户故事](docs/USER_STORIES.md)、
[COMP-INCIDENT-DASHBOARD](docs/plans/implementation/04-components/dashboard.md)。

- REQ-062 机器详情分区筛选状态：`scripts` 分区的状态、策略类别与路径关键字
  筛选分别写入 URL query `scripts_status` / `scripts_category` / `scripts_q`，
  刷新、返回或分区切换后恢复；清除筛选会同步移除对应 query。
- REQ-063 机器详情分区/子列表分页状态：`scripts_offset`、`runtime_offset`、
  `secrets_offset`、`secret_unreadable_offset`、`notes_offset`、
  `duplicates_offset`、`history_offset`、`resources_offset`、`actions_offset`
  写入 URL query 并在加载时恢复；分区导航链接携带当前筛选/分页与 `from`
  返回上下文，保留 `history.state` 滚动记忆；继续不使用
  `localStorage`/`sessionStorage` 或页面 Token 存储。

Contracts added by this task:

| Surface | Contract | Notes |
| --- | --- | --- |
| 机器详情 URL 状态 | `/dashboard/machines/{id}/{scripts,runtime,secrets,notes,history,resources,actions}?scripts_status=&scripts_category=&scripts_q=&scripts_offset=&runtime_offset=&secrets_offset=&secret_unreadable_offset=&notes_offset=&duplicates_offset=&history_offset=&resources_offset=&actions_offset=&from=` | 刷新/返回/切换分区恢复筛选与分页；`from` 保留列表上下文，不使用浏览器存储 |

Acceptance conditions added:

- AC-80: 机器详情 `scripts` 分区筛选条件写入 URL query 并在刷新/返回后恢复，
  清除筛选同步移除。— 验证：`tests/test_dashboard_browser.py`、
  `tests/test_pack_and_dashboard.py`。
- AC-81: 机器详情各分区/子列表分页 offset 写入 URL query，刷新、返回与分区
  导航后保持状态并保留 `from` 上下文，不使用 `localStorage`/`sessionStorage`。
  — 验证：`tests/test_dashboard_browser.py`、`tests/test_pack_and_dashboard.py`。
- AC-82: 相关前端测试、浏览器 E2E、JS 语法、文档检查与 EPE 门禁通过。—
  验证：下方 Verification 表。

## Dashboard state memory hardening and rendering consistency (TASK-059)

Design status: reviewed (implemented by explicit owner session request, 2027-01-02).
Design record: [TASK-059](docs/plans/TASK-059-dashboard-memory-consistency.md)、
[Dashboard 用户故事](docs/USER_STORIES.md)、
[COMP-INCIDENT-DASHBOARD](docs/plans/implementation/04-components/dashboard.md)。

- REQ-064 记忆态补强：Incident 列表 `machine_id` 筛选在刷新/返回后保持；机器
  中心快捷搜索与“仅看需关注”写入 URL query `q`/`attention=1` 并在从详情返回
  后保持；Incident 详情 dsh-pi 权限请求分页 `permission_offset` 与网络安全
  事件页每日攻击统计分页 `attack_offset` 写入 URL query 并在刷新/返回后恢复；
  继续不使用 `localStorage`/`sessionStorage` 或页面 Token 存储。
- REQ-065 同页刷新记忆态：审批历史展开状态、dsh-pi 权限模式未提交选择与用户
  管理行内未保存编辑草稿在 SSE/手动刷新后保持，保存成功后清除对应草稿。
- REQ-066 前端渲染一致性修复：数据面板 Agent 表避免固定最小宽度横向滚动并在
  移动端允许换行；数据面板加载失败更新健康横幅错误状态；趋势图表空数据渲染
  全宽占位；登录卡标题样式匹配 `h1`；移除扫描不可读文件不存在的“详情”列；
  时间线高亮最新事件；Incident 详情加载失败更新下一步占位；审计事件显示
  加载/错误行；网络安全子页统一刷新错误状态并为空/失败表格渲染错误行；
  机器详情读取失败更新 caption 并隐藏空关注框。

Contracts added by this task:

| Surface | Contract | Notes |
| --- | --- | --- |
| 记忆态 query 键 | `/dashboard/incidents/list/?machine_id=&offset=`、`/dashboard/machines/?q=&attention=1`、`/dashboard/incidents/{id}?permission_offset=&from=`、`/dashboard/network-security/events/?severity=&status=&sensor=&offset=&attack_offset=` | 刷新/返回恢复，不使用浏览器持久化存储 |
| 同页刷新状态 | 审批历史展开、未提交权限模式、用户行内草稿 | SSE/手动刷新保留，保存后清除 |

Acceptance conditions added:

- AC-83: Incident 列表 `machine_id` 筛选、机器中心快捷搜索/仅看需关注、Incident
  权限请求分页与网络安全每日攻击统计分页在刷新/返回后保持，且不使用
  `localStorage`/`sessionStorage`。— 验证：`tests/test_dashboard_browser.py`、
  `tests/test_pack_and_dashboard.py`。
- AC-84: 同页刷新保留审批历史展开状态、dsh-pi 权限模式未提交选择与用户管理
  行内未保存草稿，成功保存后清除对应草稿。— 验证：
  `tests/test_dashboard_browser.py`。
- AC-85: 修复数据面板表格横向滚动、错误/空状态、登录标题样式、不可读文件
  空列、时间线高亮、Incident 加载失败占位、审计加载/错误占位与网络安全子页
  错误状态等渲染问题。— 验证：`tests/test_pack_and_dashboard.py`、
  `tests/test_dashboard_browser.py`。
- AC-86: 相关前端/后端测试、浏览器 E2E、JS 语法、文档检查与 EPE 门禁通过。—
  验证：下方 Verification 表。

## Cross-page Dashboard memory state (TASK-060)

Design status: reviewed (implemented by explicit owner session request, 2027-01-02).
Design record: [TASK-060](docs/plans/TASK-060-cross-page-memory-state.md)、
[Dashboard 用户故事](docs/USER_STORIES.md)、
[COMP-INCIDENT-DASHBOARD](docs/plans/implementation/04-components/dashboard.md)。

- REQ-067 跨模块返回上下文：数据面板机器表、网络事件/每日攻击统计/暴露发现/
  暴露面机器链接、网络事件 Incident 链接与 Incident 详情机器链接携带来源
  `from` 上下文（含来源 query 与 `_scroll`）；详情返回链接优先返回来源页面并
  恢复筛选/分页/滚动，Incident 列表来源仍显示“返回故障事件列表”，其他来源
  显示“返回上一页”；机器详情从机器列表/机器中心返回保持既有语义。
- REQ-068 剩余钻取状态记忆：机器详情历史分区所选快照差异写入 URL query
  `diff_snapshot` 并在刷新/返回时恢复（离开 history 分区时清理 query）；网络
  安全暴露面页“查看漂移”与“暴露明细”所选机器写入 `drift_machine`/
  `detail_machine` 并在刷新/返回时恢复面板内容，竞态请求丢弃过期响应；恢复
  滚动后清理 `_scroll` query 并保留其他 query；继续不使用
  `localStorage`/`sessionStorage`。

Contracts added by this task:

| Surface | Contract | Notes |
| --- | --- | --- |
| 跨模块返回上下文 | 详情 URL `?from=<url-encoded dashboard source URL>`；来源链接携带当前 query | 详情返回页面恢复来源筛选/分页/滚动 |
| 机器历史差异状态 | `/dashboard/machines/{id}/history?diff_snapshot={snapshotId}` | 刷新/返回恢复所选快照差异 |
| 网络暴露面钻取状态 | `/dashboard/network-security/exposure/?severity=&offset=&exposure_offset=&drift_machine=&detail_machine=` | 刷新/返回恢复漂移与暴露明细面板 |

Acceptance conditions added:

- AC-87: 跨模块进入机器/Incident 详情携带来源上下文，返回链接恢复来源页面
  筛选/分页/滚动并显示正确返回文案。— 验证：`tests/test_dashboard_browser.py`、
  `tests/test_pack_and_dashboard.py`。
- AC-88: 机器历史快照差异与网络暴露面钻取机器写入 URL query 并在刷新/返回后
  恢复，竞态响应不覆盖最新选择，不使用 `localStorage`/`sessionStorage`。—
  验证：`tests/test_dashboard_browser.py`、`tests/test_pack_and_dashboard.py`。
- AC-89: 恢复滚动后清理 `_scroll` query；相关前端/后端测试、浏览器 E2E、
  JS 语法、文档检查与 EPE 门禁通过。— 验证：下方 Verification 表。
