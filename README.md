# Unified AIOps Platform

统一 AI 运维平台：把散落在各机器/项目中的运维脚本与配置集中整理为可纳管的运维能力，打通“脚本 → Agent 接入 → 人工接入”的故障处理闭环。平台规格见 [SPEC.md](SPEC.md)，工作范围、边界与命令见 [AGENTS.md](AGENTS.md)，Dashboard 用户故事与交互基线见 [docs/USER_STORIES.md](docs/USER_STORIES.md)，落地方案见 [docs/plans/implementation/README.md](docs/plans/implementation/README.md)，运行与演练说明见 [docs/operations.md](docs/operations.md)。

## 已实现范围

- **Incident API（FastAPI + SQLAlchemy/PostgreSQL）**：告警创建/按 fingerprint 并发去重、状态机、时间线、审批绑定（action + params hash）、过期校验、幂等请求、审计查询/JSONL 导出、Prometheus 文本指标；本地 SQLite 与 PostgreSQL 迁移均支持。
- **多用户与 RBAC**：数据库用户（`admin` / `operator` / `viewer`）与可撤销/可过期的 API Token；Token 仅保存 SHA-256 摘要、明文只在创建时返回一次；用户 Token 自动绑定操作者并阻止请求体冒充；`machine_scope` 可按机器隔离 operator/viewer 的机器、脚本/Action 目录、盘点/心跳、Incident 与审计（空列表=全部，admin/service 全局）；Dashboard 使用环境变量配置的管理员账号密码登录，服务端保存 scrypt 密码哈希与哈希化会话记录，通过 `HttpOnly`/`SameSite=Lax` 会话 Cookie 认证并支持退出登录；登录仅接受当前配置的管理员，Dashboard 不再提供 API Token 输入或页面 Token 管理，保留用户管理与平台管理审计（`/api/v1/audit/platform`）查看；Bearer API Token 继续用于机器上报、StackStorm、CLI 与 API 客户端，`AIOPS_API_TOKEN` 继续作为部署/StackStorm 服务管理员凭据。
- **多机器注册与作用域**：机器注册表（machine_id、地址、local/ssh、环境、标签、启停、心跳与最近盘点摘要），启动时从 `AIOPS_MACHINE_REGISTRY` 幂等同步；Incident 可关联并按 `machine_id` 过滤，审计与恢复工作流载荷携带机器标识；各机器只读盘点可通过 API 上报。
- **事件接入**：Alertmanager 与 Zabbix Webhook 规范化、大小限制、脱敏和去重，支持 `/api/v1/webhooks/alertmanager` 与 `/api/v1/webhooks/zabbix`。
- **执行域 Runner**：Linux（Local/SSH 可选）、Docker（SDK，可注入测试客户端）、Kubernetes（Python Client，可注入测试客户端），均只接受注册操作与校验参数。
- **本机脚本纳管与盘点**：Action Wrapper 支持 `AIOPS_SCRIPT_MANIFEST` 外部清单纳管部署主机上散落的既有脚本（不复制、不重写；SHA-256 完整性校验；内置 Action 路径覆盖与自定义只读 Action）；`aiops.action_wrapper --validate-only` 提供无副作用预检（复用输入/路由/目标白名单/Schema/危险字符校验并返回风险/审批/只读/超时元数据，不执行 handler/health check、不读写幂等库、不创建 state DB，不替代审批）；清单可选顶层 `roots` 声明默认盘点根目录，`aiops-machine-report`/`aiops-scripts` 在未给出 `--root`/`AIOPS_SCRIPT_ROOTS` 时自动采用（显式参数优先）；`AIOPS_MACHINE_REGISTRY` 为每台机器路由独立清单并在 SSH 机器上用固定 argv + 远程 `sha256sum` 校验执行；`python -m aiops.infrastructure.script_inventory` 与 `aiops-runtime-audit` 只读盘点/核验 systemd/cron 绑定；真实本机测试见 `tests/test_machine_scripts_real.py`，说明见 [docs/operations.md](docs/operations.md)。
- **机器报告与上报**：`aiops-machine-report` 合并只读脚本盘点与 systemd/cron 运行时绑定审计，输出 `inventory_ok`/`runtime_ok`/`runtime_bindings`，可按机器清单解析并显式 `--upload` 上报到 `/api/v1/machines/{id}/inventory`；`--emit-incidents` 进一步把 runtime 未覆盖引用、manifest 完整性失败、`security_blocked` 与 `runtime_drift` 策略项写入统一 Incident（稳定 fingerprint 去重，不自动修复主机）；盘点中显式 policy disposition 优先于 duplicate 分类；Token 仅从环境变量读取，不上命令行/日志；机器中心显示 runtime 审计状态。
- **机器脚本/Action 目录 API 与详情视图**：`GET /api/v1/machines`、`/api/v1/machines/{id}/scripts`（支持状态/策略类别/路径筛选及 `limit`/`offset`，`include_details=false` 只返回摘要）、`/actions`（`limit`/`offset`）、`/inventory/history`、`/inventory/snapshots` 与 runtime/secret/unreadable/duplicate 分项端点均返回 `total`/`limit`/`offset` 分页；`GET /api/v1/machines/{id}/scripts` 查看已上报盘点明细、runtime 未覆盖项、manifest 校验、不可读文件策略处置和重复组评审状态；`GET /api/v1/machines/{id}/inventory/history` 从平台审计事件分页返回该机器历次盘点上报的脱敏聚合摘要（含 `snapshot_id` 关联快照；盘点/runtime/脱敏扫描/Action/重复组，`masked_*` 字段避免被敏感词脱敏）；每次上传保存最近 20 份盘点快照（`/inventory/snapshots`、`/inventory/snapshots/{id}`）并计算脚本状态与元数据（policy/摘要/重复计数/可执行位）、manifest（状态/期望与实际摘要/reference/source/category/path）、Action 目录（新增/移除/风险/审批/Schema 等变化字段）和计数变更（`/inventory/diff`，上传响应/CLI 输出含 `snapshot_id` 与 `inventory_changes`；无既有盘点时为 `available:false, first_report:true`，升级后首次上传则以既有最新盘点为基线；审计历史仅记录聚合计数）；`aiops-machine-report` 将脱敏 Action 元数据（risk/审批/只读/超时/Schema/source reference）随盘点上报为 `action_catalog`，`GET /api/v1/machines/{id}/actions` 优先读取已上传目录（`catalog_source=inventory_report`，供 Railway 中央控制面使用），否则回退本机 manifest（`local_manifest`），不返回脚本原文/错误参数路径或密钥；Dashboard 机器详情拆分为概览、脚本盘点、Runtime 未覆盖、凭据扫描、不可读与重复组、盘点历史与差异、Actions 子路由，每项查询均分页展示；点击“查看差异”调用 `/inventory/diff` 展示快照对比。
- **机器心跳 CLI**：`aiops-machine-heartbeat`（`python -m aiops.workers.machine_heartbeat`）通过环境变量 Bearer Token 调用机器心跳端点，仅续期 `last_seen_at`/在线状态，不重扫脚本、不上传盘点、不创建 Incident；支持外部 cron/systemd timer 定期调度，Token 不出现在输出/错误中。
- **脱敏内联凭据扫描**：`aiops-secret-scan` / `aiops-machine-report --secret-scan` 只读扫描纳管脚本中的敏感键赋值与常见 token 前缀，输出仅含 path/line/kind/key/severity/fingerprint 的脱敏结果（绝不输出/存储凭据值）；机器报告/API 严格拒绝额外字段，Dashboard 展示脱敏 findings；未被 `security_blocked` 策略覆盖的路径经 `--emit-incidents` 生成高风险 `ScriptSecretFinding` Incident。
- **AI 诊断（OpenClaw / dsh-pi）**：上下文脱敏与大小限制、严格 JSON Schema 验证、Action 白名单与本地风险/人工审批重判；`OpenClawAdapter` 调用 `/v1/responses`，新增本地 `python -m aiops.infrastructure.integrations.ai.dsh_pi` 子进程适配器复用我们的 dsh-pi（支持 `--incident`、`--advance`、`--notify`，剥离 `AIOPS_*` 密钥环境变量、错误脱敏、无 shell 调用）。
- **自动运维分诊 Worker**：`python -m aiops.workers.triage_worker`（可选 `[triage]` 安装 `deepseek-harness-sdk`）轮询新告警，进入 `AI_ANALYZING` 后通过 DeepSeek Harness Python SDK 调用 `dsh-pi --profile sdk`（dsh-pi 内置 SDK patch 挂载其 persona/rules/skills、SQLite 会话与加密凭据、保存的 provider 目录）诊断；`AIOPS_DSH_PI_FALLBACK_MODELS=provider:model,...` 支持在模型额度耗尽/上游错误/超时时依次切换备用模型路由；所有路由因额度/限流失败时按有界指数退避自动重试（`AIOPS_TRIAGE_QUOTA_RETRY_*`）后再升级人工，且每次输出都继续经过同一 Schema、风险策略和人工审批。仅允许本地策略判定 `auto_executable` 的参数化非只读动作通过受控 Action Wrapper 执行并验证恢复。dsh-pi 失败、策略/参数拒绝、动作失败或只读/需审批建议会转 `ESCALATED`/`AWAITING_HUMAN`，通过 notification-hub 的指定渠道（可设 `feishu`）发送人工介入/审批通知；本地 SQLite 状态保证幂等与失败重试，不把 dsh-pi 凭据放入 Railway 控制面。
- **飞书群 @运维机器人触发 dsh-pi**：`POST /api/v1/feishu/events` 接收飞书自建应用机器人的 `im.message.receive_v1` 事件（支持 Verification Token、Encrypt Key 签名校验与 AES-256-CBC 解密）；仅处理白名单群/发送者的群聊 @ 提及文本，按 `message_id` 持久化去重，创建 `source=feishu` 的 Incident 并进入现有自动分诊 Worker/dsh-pi 流程，同时通过飞书应用机器人回复处理链接。未配置白名单时默认忽略事件；需要飞书后台配置事件订阅/权限并设置 `AIOPS_FEISHU_*` 环境变量。
- **人工审批回调与通知**：notification-hub 通知模板、可选 `actions + callback_url` 绑定、HMAC-SHA256 签名/时间窗/过期/幂等/绑定校验；confirm/cancel 映射 approve/reject，支持 takeover 与 close。Railway 现有 MagicPush 网关使用通用 `/notify` 契约（`AIOPS_NOTIFICATION_ACTIONS_ENABLED=false`，消息内 Dashboard 链接审批），已用真实诊断消息验证 `delivered=true`。
- **StackStorm Pack**：`aiops`（Incident/动作/审批/Rules/Orquesta workflows）与 `ops_ai`（`ops_ai.openclaw_diagnose`），含契约 JSON Schema。
- **Incident Dashboard**：管理员账号密码登录与 `HttpOnly` 会话 Cookie（无页面 API Token 输入、无 `sessionStorage`、无页面 Token 管理）；按页面拆分路由：`/dashboard/`（登录）、`/dashboard/overview/`（运维健康度、性能资源与 Agent 使用数据面板）、模块入口页 `/dashboard/incidents/`（故障概览）、`/dashboard/machines/`（机器概览）、`/dashboard/network-security/`（网络安全概览）、`/dashboard/users/`（用户概览）、`/dashboard/audit/`（审计概览）展示 KPI 指标卡、可视化图表与子路径入口；各模块入口页顶部提供主入口，机器中心额外提供“机器快捷入口”卡片（支持搜索与“仅看需关注”，搜索/关注筛选写入 URL query 并在详情返回时保持）直接进入单机详情，机器列表支持服务端 `q`/`status`/`environment`/`transport` 筛选并写入 URL query，每行提供显式“查看详情”并保留返回上下文；页面通过 URL query 与 `history.state` 记忆筛选、分页和滚动位置，从 Incident/机器列表进入详情后返回保留列表上下文；Incident 列表 `machine_id` 筛选、Incident 权限请求分页与网络安全每日攻击统计分页同样写入 URL query 并恢复；机器详情各分区（脚本筛选与各分区/子列表分页）同样以 URL query 记忆并在刷新、返回与分区切换后保持；同页刷新保留审批历史展开状态、dsh-pi 权限模式未提交选择与用户管理行内未保存草稿；数据面板/网络安全等跨模块详情链接携带 `from` 返回上下文，返回时恢复来源筛选、分页与滚动；机器详情历史 `diff_snapshot` 与网络安全暴露面 `drift_machine`/`detail_machine` 写入 URL query 并在刷新/返回时恢复；详细页面位于 `/dashboard/incidents/list/`（故障列表）、`/dashboard/incidents/{id}`（Incident 日志/审批/人工处置表单）、`/dashboard/machines/list/`（机器列表与注册）、`/dashboard/machines/{id}` 及其 `/scripts`、`/runtime`、`/secrets`、`/notes`、`/history`、`/resources`、`/actions` 分区、`/dashboard/network-security/events/`、`/dashboard/network-security/blocklist/`、`/dashboard/network-security/exposure/`、`/dashboard/users/manage/`（用户管理明细与平台审计）、`/dashboard/audit/events/`（审计事件明细）；机器详情首屏展示身份/心跳摘要、健康关注项与 7 个信息导航卡片（脚本盘点、Runtime 未覆盖、凭据扫描、不可读与重复组、盘点历史与差异、硬件资源、Actions）及分区计数，脚本筛选提供中文标签与清除筛选，快照差异以结构化变更分组展示；机器、Incident、用户、平台审计与审计事件查询均通过 `limit`/`offset` 分页。通知链接直达 `/dashboard/incidents/{id}`，同时兼容旧的 `#incident/{id}` 登录后重定向；详情页展示告警载荷、时间线、审批卡片、AI 摘要/恢复记录、机器跳转，以及“给 dsh-pi 的处理方向”输入框、带说明输入的“确认告警”和“人工关闭（必填说明）”表单；处理方向通过 `/guidance` 写入 Incident 并触发 Worker 重新分析（旧待审批标记为 superseded）；详情页可切换 Incident 的 dsh-pi 权限模式（`read-only` / `workspace-write` / `danger-full-access`），并对待批准的 dsh-pi 工具权限请求执行“批准一次/拒绝”；终态隐藏表单；已拒绝/过期/非待审批动作不显示为可执行；数据面板、登录标题、时间线、审计与网络安全子页修复加载/错误/空状态及移动端表格渲染。
- **部署与治理**：单镜像多角色 `lanshi47/unified-aiops`（Docker Hub tags `0.1.0`/`latest`，含 Node 与 `[triage]` 依赖；默认入口为 Incident API，`agent` 参数或 `AIOPS_ROLE=agent` 运行主机 Agent，`triage` 参数或 `AIOPS_ROLE=triage` 运行自动分诊 Worker）、`deploy/docker-compose.yml`（Incident API + PostgreSQL，可按 `AIOPS_IMAGE` 拉取 Hub 镜像或 `--build` 本地构建）、Dockerfile、`railway.json` + `deploy/entrypoint.sh`（Railway Docker 构建、自动迁移、`$PORT` 监听、`DATABASE_URL`/`AIOPS_DATABASE_URL` 兼容）、`home`/`lanshi-dev`/`lab` 机器示例、StackStorm/OpenClaw/notification-hub 集成说明与迁移脚本；`docker run` 与 `docker compose` 两种部署命令见 [docs/operations.md](docs/operations.md#docker-hub-single-image-dual-role-lanshi47unified-aiops)。

- **子容器本地 agent**：`deploy/agent/` 提供本地子容器示例（复用应用镜像）：本地 env 文件提供机器 ID/API URL/Token，独立 `data/agent-config/` 目录只读挂载清单/策略（不挂载父容器密钥目录）、脚本 roots 与 systemd/cron；`python -m aiops.workers.machine_agent` 循环执行盘点/脱敏扫描/快照上报与心跳，输出单行脱敏 JSON 事件、不打印 Token；常驻 Compose 示例使用 `restart: unless-stopped`、禁用父镜像 HTTP healthcheck、JSON 日志轮转（10m×3）；不执行脚本/高风险 Action、不挂载 Docker socket、不使用 privileged。
- **网络安全模块（攻击预防与监控）**：新增 `MOD-NETSEC`（设计记录 [ADR-008](docs/plans/implementation/08-decisions/ADR-008-network-security-module.md) / `TASK-052`，reviewed）：`POST /api/v1/webhooks/network-security`（Webhook Token）与 operator 手工/API 事件录入支持字段白名单、IP/端口/大小校验与脱敏，按 fingerprint 幂等累计次数，critical/high 新事件默认创建并关联 `source=network-security` 的 Incident；事件支持分页/过滤、`machine_scope`、状态机（acknowledged/mitigated/closed/false_positive）与平台审计；盘点新增 `firewall_rules` 字段，`/api/v1/network-security/exposure|findings|machines/{id}/drift` 提供监听端口/服务/证书/防火墙规则暴露面、网络漂移与风险发现（公网高危端口、证书过期/30 天内到期、任意来源放行高危/全部端口规则）；预防封禁名单仅 operator 提议、admin 批准/撤销并支持到期与审计，响应明确 `enforcement=requires_registered_action_job`（平台不自动修改主机防火墙）；Dashboard 新增 `/dashboard/network-security/` 概览页与 `/events/`、`/blocklist/`、`/exposure/` 子页及侧栏“网络安全”；迁移 `migrations/postgres/0014_network_security.sql`，测试见 `tests/test_network_security.py`。
- **SSH 硬件资源与每日网络攻击监控**：新增只读采集器 `aiops-ssh-monitor`（本地固定命令 / OpenSSH `StrictHostKeyChecking=yes`，不接收任意命令、不修改主机/防火墙），采集 CPU/GPU/内存/磁盘/网络资源并上报 `POST /api/v1/machines/{id}/resources`，按 UTC 日汇总 UFW/sshd 攻击拦截日志并上报 `POST /api/v1/machines/{id}/network-attacks`；API 提供资源最新/历史/速率、机器汇总 `resources`、每日攻击统计查询与网络安全 overview 的 `attacks` 字段；Dashboard 机器中心增加 CPU/GPU/内存/磁盘 KPI 与资源图表、机器详情新增“硬件资源”分区、网络安全入口增加今日/近 7 天攻击拦截 KPI/趋势、事件子页增加每日攻击统计表；迁移 `migrations/postgres/0015_monitoring.sql`，测试见 `tests/test_monitoring.py`、`tests/test_ssh_monitor.py`。

## 代码分层

`src/aiops/` 按依赖方向分层：

- `src/aiops/contracts/`：接口与用例共享的请求/响应契约（Pydantic 模型）。
- `src/aiops/domain/`：纯领域规则（状态机、领域错误、时间工具）。
- `src/aiops/application/`：应用服务与用例编排（`src/aiops/application/services/`、Job/Watchdog/Runbook/Automation/知识库/密钥引用等）。
- `src/aiops/interfaces/`：HTTP API 路由、入口与 Feishu 入站适配。
- `src/aiops/infrastructure/`：持久化模型/迁移/Outbox、配置、安全、脚本盘点、执行适配器（Action Wrapper/Runners）、AI 与审批集成。
- `src/aiops/workers/`：`triage_worker`、`machine_agent`、`machine_heartbeat` 等主机侧工作进程。

生产 Docker entrypoint 与 console scripts 已使用分层 canonical 模块路径；旧顶层模块路径保留为兼容 shim，转发到分层后的实现，因此既有外部 `python -m aiops.*` 与测试导入保持可用。分层依赖方向及 canonical 入口路径由 `tests/test_layered_architecture.py` 约束。

## 目录结构

| 路径 | 说明 |
| --- | --- |
| `AGENTS.md` | 工作区范围、边界、权威命令与 BTAE 约定 |
| `SPEC.md` | 平台规格（SPEC-001）：意图、需求、行为、契约与验收条件 |
| `src/aiops/` | Incident API、Action Wrapper、Runners、AI Adapter、审批/回调、事件接入与迁移工具 |
| `tests/` | 正向/负向契约测试、并发去重、签名/过期/幂等、重启恢复与 PostgreSQL 集成测试 |
| `migrations/postgres/` | PostgreSQL 初始迁移（可重复执行） |
| `dashboard/` | 轻量多页 Incident Dashboard 静态应用（登录、数据面板、故障列表/详情、机器列表/详情、网络安全、用户、审计；由 API 在 `/dashboard/` 托管并提供详情深链路由） |
| `stackstorm/packs/` | StackStorm `aiops` 与 `ops_ai` Pack（actions/rules/workflows/schemas） |
| `deploy/` | Compose、Dockerfile、环境变量示例、机器注册/脚本清单示例与 StackStorm 集成说明 |
| `railway.json` | Railway Dockerfile builder、`/health` 健康检查与失败重启策略 |
| `docs/operations.md` | 运行、配置、迁移、备份/恢复演练、可观测性与回退说明 |
| `docs/plans/` | 任务记录、落地方案与 ADR 入口 |
| `engineering/` | EPE 治理配置与任务/证据记录 |
| `linxi-chat-secrets.env`、`notification-callback-secret.txt` | 受保护敏感文件，禁止读取内容入档、提交或外传；真实密钥统一放 `.env` / `.env.local`（均已 gitignore） |

## 状态与边界

- 设计：`SPEC-001`、`docs/plans/implementation/` 架构/契约/组件文档与 ADR-001 已按仓库所有者 2026-12-21 指令标记为 `approved`。OpenClaw 版本/响应结构、StackStorm 镜像版本与生产灰度仍需负责人在部署前确认。
- 已落地：平台代码、契约测试、Pack、Dashboard 与部署模板；多用户 RBAC、机器注册/盘点、按机器脚本路由与机器中心 Dashboard 已实现，设计增量见 draft `ADR-002` 与 `TASK-005`（等待仓库所有者批准）；已跟踪 notification-hub 保持原样并复用。
- 真实主机、密钥、生产数据不进入仓库；AI 只提供分析与建议，执行必须经 Action 白名单和本地策略/审批。

## 运行与测试

```bash
# 安装本地开发环境（Python 3.11+）
uv venv .venv
uv pip install --python .venv/bin/python -e '.[dev]'

# 全量测试（含契约、API、回调、Runners、Pack、Dashboard 与重启恢复）
.venv/bin/pytest

# 可选 Dashboard 浏览器 E2E（需 playwright install chromium；不可用时自动跳过）
.venv/bin/pytest -q tests/test_dashboard_browser.py

# 启动本地 Incident API（另有 docs/operations.md 与 deploy/ 说明）
AIOPS_DATABASE_URL=sqlite:///./data/aiops.db \
AIOPS_API_TOKEN=local-dev-token \
AIOPS_ADMIN_USERNAME=admin \
AIOPS_ADMIN_PASSWORD_HASH='<python -m aiops.infrastructure.passwords hash 生成的 scrypt 哈希>' \
AIOPS_CALLBACK_SECRET=local-test-callback-secret \
.venv/bin/uvicorn aiops.interfaces.http.main:app --host 127.0.0.1 --port 8080
```

生成管理员密码哈希（交互式输入，不在命令行传明文）：

```bash
.venv/bin/python -m aiops.infrastructure.passwords hash
```

打开 `http://127.0.0.1:8080/dashboard/` 后使用管理员账号与密码登录；浏览器只保存服务端签发的 `HttpOnly` 会话 Cookie，不保存 API Token。

PostgreSQL 部署先执行迁移 `python -m aiops.infrastructure.persistence.migrate --database-url "$AIOPS_DATABASE_URL"`，再启动 API；`deploy/docker-compose.yml` 已包含该步骤。notification-hub 仍是独立既有服务，其完整 `npm test` 需要运行环境中的可选 `better-sqlite3` 依赖；依赖无关的基线测试与平台兼容性测试见 [docs/operations.md](docs/operations.md)。
