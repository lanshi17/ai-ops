---
schema_version: 1
id: ARCH-002
type: Architecture
name: "Unified AIOps Platform Java migration"
design_status: reviewed
implementation_status: in_progress
verification_status: pending
---

# 09 Java 迁移方案（MJES 1.0）

Status: reviewed
Related: `ARCH-001`, `MOD-CORE`, `MOD-INCIDENT`, `TASK-058`, `docs/MJES_v1.0.md`

## 目标

按 [MJES 1.0](../../MJES_v1.0.md) 将平台后端从 Python 渐进迁移到 Java 25，
保持 HTTP 契约、错误码、状态机、数据模型和平台边界不变。迁移采用
Strangler Fig 方式：Python 实现继续作为生产基线，Java 实现按层补齐并通过
契约测试后再切换入口，不在同一次变更中移除 Python 代码。

## 工程基线

- 构建：Maven Wrapper（`java/mvnw`）+ Spring Boot 4.2.1 BOM，依赖版本由 BOM
  固定；`--release 25`，`maven-enforcer-plugin` 校验 JDK 25 与 Maven 版本。
- 目录：`java/src/main/java/dev/lanshi/aiops/`，分层包
  `domain` / `contracts` / `application` / `infrastructure` / `interfaces` /
  `workers`，由 ArchUnit 测试约束依赖方向。
- 测试：JUnit 5（Spring Boot 4 自带 JUnit 6 运行时）、AssertJ、ArchUnit；
  JaCoCo 生成覆盖率报告；核心领域逻辑以 Python 测试向量做等价校验。
- 运行：JDK 25、SLF4J/Logback 结构化日志、Actuator 健康检查、优雅关闭；
  容器部署阶段再补非 root 镜像、资源限制与健康探针。
- AI 集成依赖策略：AI 侧迁移不自行实现通用 AI/LLM SDK；复用成熟、持续维护的
  现有依赖（官方/社区 Java SDK 或 Spring AI 等），选型前联网核实版本、维护状态
  与兼容性，仅保留平台侧的薄适配、策略校验与脱敏逻辑。已联网核实 Maven 元数据：
  `com.openai:openai-java` 最新 5.12.1、`org.springframework.ai:spring-ai-bom` 最新
  2.1.1；当前 OpenClaw 为平台专用 Responses 风格 HTTP 服务，使用 JDK 标准库
  `java.net.http.HttpClient` 做薄传输适配，不引入或自研通用 AI SDK。

## 模块映射

| Python 模块 | Java 目标包 | 状态 |
| --- | --- | --- |
| `src/aiops/domain/errors.py`、`src/aiops/domain/state_machine.py`、`src/aiops/domain/time.py`、`src/aiops/domain/dsh_pi.py` | `domain.error`、`domain.incident`、`domain.time`、`domain.ai` | 已迁移（首批） |
| `src/aiops/infrastructure/security.py` | `infrastructure.security` | 已迁移（首批） |
| `src/aiops/contracts/schemas.py` | `contracts` | 已迁移（全部请求契约与校验规则；HTTP JSON 绑定待接入） |
| `src/aiops/infrastructure/config.py` | `infrastructure.config` | 已迁移（Settings 环境变量快照与绑定解析） |
| `src/aiops/infrastructure/persistence/*`、`migrations/postgres/*` | `infrastructure.persistence` | 进行中（JDBC 连接/事务、SQLite schema 与旧库兼容、Incident/Job/审批/幂等/Outbox/用户 Token/机器/盘点与盘点快照/资源快照/攻击日报/网络安全事件/封禁名单仓储已迁移；PostgreSQL 实机迁移验证与暴露面/风险发现仓储待迁移） |
| `src/aiops/infrastructure/integrations/ai/*`、`src/aiops/infrastructure/execution/action_wrapper/*`、`src/aiops/infrastructure/execution/runners/*`、`src/aiops/infrastructure/host_catalog.py`、`src/aiops/infrastructure/machine_config.py`、`src/aiops/infrastructure/script_inventory.py`、`src/aiops/infrastructure/script_policy.py`、`src/aiops/infrastructure/integrations/approvals/*`、`src/aiops/infrastructure/runtime_binding.py`、`src/aiops/infrastructure/secret_scan.py` | `infrastructure.integrations.ai`、`infrastructure.integrations.approvals`、`infrastructure.execution.action_wrapper`、`infrastructure.execution.manifest`、`infrastructure.execution.registry`、`infrastructure.execution.runners`、`infrastructure.config`、`infrastructure.script` | 进行中（AI 输出严格校验（含 C0/DEL 控制字符与空白错误修正）、本地风险/白名单策略、AI 输入边界构建与脱敏、固定 argv 诊断上下文采集、OpenClaw JDK HttpClient 薄传输/响应解析/适配器、DshPi CLI 固定 argv 子进程适配/环境密钥清理/prompt 构造/有界会话历史/JSON 提取、DshPi CLI 编排（stdin/文件/Incident 获取上下文、本地策略复核、Incident API 流转与诊断写回、审批/通用诊断通知、稳定退出码 0/2/4/5/6/7）、通知中心适配（审批/升级/恢复/诊断模板、脱敏与字段上限、JDK HttpClient 客户端、超时/上游/失败分类、适配器默认值与 action 开关）、飞书适配（审批/恢复/诊断卡片、tenant token 缓存、线程回复、卡片发送、API 错误、事件 URL challenge/X-Lark SHA-256 签名/AES-256-CBC 解密/验证 token 解析）、回调归一化（notify.action 与直接签名 payload、决策映射、时间与绑定字段校验）、签名通知回调端点（HMAC 时间窗/签名校验、JSON 归一化与决策传递）、只读脚本清单扫描/完整性校验/重复组/策略分类/CLI、systemd/cron runtime binding 引用审计与分类/未覆盖引用/CLI、脚本敏感信息只读脱敏扫描/安全模式排除/指纹与 CLI 退出码、内置 Action 元数据与参数 Schema 校验、机器本地脚本清单解析、统一 host catalog 解析、机器 registry 校验、Action 目录构建、Action Wrapper 预检与机器路由、Action 执行引擎 `execute`/`execute_stdin`/`catalog`、内置 Runner 与脚本 handler 编排、健康检查、高危写操作 rollback 约束、Action Wrapper CLI `--input`/`--validate-only`/`--list-actions`、Linux 本地 ProcessBuilder Runner、OpenSSH 固定 argv 适配器、Docker CLI 适配器、Kubernetes kubectl 适配器、共享红名单/超时/脱敏原语、独立 SQLite 幂等状态存储、Local/Remote ScriptExecutor 与脚本摘要校验已迁移；DshPi SDK 后端与 Worker 集成待迁移） |
| `src/aiops/application/services/*`、`src/aiops/application/*` | `application` | 进行中（Incident intake/Dedup/查询/ack/resolve/transition/执行与健康检查报告/审批批准与拒绝/签名回调处理（notify.action 与直接 payload 绑定校验、幂等投递、批准/拒绝/接管/关闭、过期事件、Job/恢复工作流与 outbox）/飞书事件处理（允许列表与消息归一化、群聊消息创建 Incident、线程消息 guidance、消息 receipt 幂等、审批卡片批准/拒绝、线程绑定与冲突判定）/AI 诊断与 triage guidance/Job 创建与租约生命周期/用户与 API Token RBAC、平台审计/机器注册、查询、更新、心跳与硬件资源上报/管理员 scrypt 密码同步、登录登出与会话 Cookie/网络攻击日报聚合与安全事件手工录入与 Webhook 接入、去重、状态流转、Incident 关联/封禁名单提议、审批、撤销、过期判定与审计/盘点报告校验、快照、差异与历史/盘点集合、脚本筛选与已上传 Action 目录查询/机器本地 manifest 与 machine registry Action 目录查询/网络暴露面、高危端口/证书/防火墙风险发现、网络目录漂移、网络安全概览、维护窗口创建/查询/machine scope 过滤/停用与告警抑制、变更记录创建（details 脱敏）/分页过滤列表/按 Incident machine/service 时间窗关联、知识条目创建/过滤分页/查看/管理员审批与 CLOSED Incident postmortem 草稿生成（timeline/诊断/解决结果快照、幂等复用）已迁移；Action 执行器/Runner 等待迁移） |
| `src/aiops/interfaces/http/*` | `interfaces.http` | 进行中（`/health`、根重定向、请求 ID/大小限制、统一错误响应、Incident 核心与执行/审批/AI 诊断/指引端点、Job 查询与租约端点、用户/Token/whoami/login/logout/平台审计端点、机器注册/列表/详情/更新/心跳/资源上报与查询端点、机器盘点上报/查询/历史/快照/差异/集合/脚本/Actions 端点、机器网络攻击上报/攻击统计/安全事件录入/详情/状态/查询端点、网络安全 Webhook 接入端点、notification-hub 签名回调端点、`/api/v1/maintenance-windows` 创建/列表/停用端点、`/api/v1/changes` 创建/列表与 `/api/v1/incidents/{id}/changes` 变更关联端点、`/api/v1/knowledge` 创建/列表/详情/审批与 `/api/v1/incidents/{id}/postmortem` 端点、`/api/v1/feishu/events` 飞书事件端点、`/api/v1/incidents/{id}/feishu-thread` 线程绑定端点、封禁名单创建/列表/详情/审批/撤销端点、暴露面/风险发现/网络漂移/安全概览端点、服务令牌/用户 Token/管理员会话 Cookie/Webhook Token 鉴权及操作者绑定） |
| `src/aiops/workers/*` | `workers` | 进行中（machine heartbeat Worker：机器心跳 HTTP 客户端、MACHINE_ID 校验、Bearer 认证、超时/HTTP/无效响应错误分类、token 脱敏、CLI 参数/环境变量解析与 0/1/2 退出码已迁移；Machine Report 组合构建（inventory/runtime binding/secret scan/action catalog）、审计 Incident 生成（runtime/manifest/drift/security-blocked 分组/secret findings 去重与稳定指纹）、报告上传与 Incident 批量 emit 错误分类已迁移；Machine Agent 配置解析、report/audit/upload/heartbeat 循环、一次运行、常驻调度、CLI 与错误脱敏事件已迁移；独立 machine report CLI（`--root`/manifest/registry/host catalog/`--max-depth`/runtime audit/secret scan/output 文件、`--upload` 与 `--emit-incidents`、token 错误/报告上传错误/Incident emit 错误分类与退出码 0/1/2）已迁移；Monitoring Collector Worker（配置/环境解析、machine registry 选择、资源/攻击上报 HTTP 客户端、cycle 上传、runOnce、daemon 调度、CLI 与 token 脱敏、SSH/local 固定脚本采集、资源指标与 UFW/sshd 攻击日志解析、SSH StrictHostKeyChecking/key env/known_hosts 固定 argv）已迁移；triage Worker 基础层（SQLite `TriageStateStore` 阶段/恢复反馈持久化、幂等更新、feedback 脱敏、terminal 清理；`IncidentApiClient` 列表/详情/审批/permission-request/transition/diagnosis/execution/health-check/feishu-thread/job/知识查询/日志端点与错误分类）已迁移；`TriageWorker` 核心编排（RECEIVED/AI_ANALYZING 列表诊断、AI 两阶段重试、quota 退避重试状态、AWAITING_HUMAN 审批通知、ESCALATED 通知、状态恢复、低风险 REMEDIATING Job 入队、通知/通知失败状态记录）已迁移；Job claim 循环（最多 10 个、worker_id/lease_seconds、心跳、日志追加、registry 自动修复判定、ActionSchema 校验、ActionWrapper 执行、complete/fail、AUTO_EXECUTION_DISABLED/NOT_REMEDIATION_ACTION/INVALID_PARAMS 策略失败升级）已迁移；Feishu 卡片模式（审批/升级/恢复卡片发送、chat 选择、临时客户端、消息 id 绑定飞书线程）与 recovery feedback（成功恢复/动作完成 outcome 判定、REDACTED context 快照、pending 队列、发送/失败重试/标记 sent、通知发送）已迁移；DSH permission request 轮询（ttl≥5s、poll/timeout、approved→allowed-once、rejected→rejected、expired/cancelled/timeout 取消、API 错误 fail-closed）与 Triage Worker CLI（`--once`/daemon、`--interval`/`--max-age`/`--state-db` 覆盖、triage_cycle 事件、配置/循环错误 JSON 与 2 错误退出码）已迁移） |
| `dashboard/` | 静态资源由 Java 入口托管 | 已迁移（`DashboardController` 托管 `dashboard/` 静态资源：`/dashboard`→`/dashboard/` 307、index/静态文件 MIME、incidents/machines list 页、incident/machine 动态页与 machine section 白名单、SPA 目录 index、路径穿越防护、缺失资源 503；根 `/` 重定向保留） |

## 迁移阶段

1. **基座**：Maven 工程、域模型、错误码、安全/脱敏原语与架构测试。
2. **契约**：请求模型校验、错误响应格式、分页/过滤参数契约。
3. **持久化**：SQLite/PostgreSQL 双支持、迁移基线、幂等/去重事务。
4. **核心 API**：Incident 生命周期、时间线、审批绑定、审计、RBAC。
5. **执行域**：Job 派发/租约、Action Wrapper、脚本盘点与机器上报。
6. **集成**：通知回调、Webhook 接入、AI 适配器、飞书事件。
7. **Worker 与切换**：triage/machine worker、Docker 入口迁移、Python
   实现降级为只读兼容层并最终移除。

## 验证要求

- 每个迁移模块的 Java 测试必须覆盖 Python 基线中的正向、负向和边界用例。
- HTTP 契约切换前，对同一请求/响应样例比对 Python 与 Java 输出。
- `cd java && ./mvnw verify` 通过，且 JaCoCo 报告覆盖核心领域逻辑。
- 不改变平台安全边界：审批绑定、最小权限、脱敏、禁止任意命令执行。

## 隐私扫描核验

2027-01-02 对 `java/`（345 个文本文件，含 `mvnw`/`mvnw.cmd`）执行
`scripts/secrets_scan.py --worktree`：111 条命中均为已核验的非凭据误报
（18 条 Maven Wrapper 3.4.0 代理认证代码标识符、33 条主源码变量/环境变量
读取/脱敏与扫描正则模式定义、60 条测试合成 fixture 与 mock 响应 token 读取；
110 条 ASSIGN 模式、1 条 SHAPE 合成 fixture），未发现真实密钥、`.env`、私钥或
二进制凭据。已在 `.secrets-scan-ignore` 增加对应的 Java 路径级窄白名单规则；
重跑 worktree 扫描为 clean（111 suppressed，exit 0），负向对照（主源码字面
`API_TOKEN` 赋值）被检出（exit 1）。`ggshield` 熵扫描需 GITGUARDIAN API key，
本轮未执行（NOT RUN）。
