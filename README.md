# Unified AIOps Platform

统一 AI 运维平台：把散落在各机器/项目中的运维脚本与配置集中整理为可纳管的运维能力，打通“脚本 → Agent 接入 → 人工接入”的故障处理闭环。平台规格见 [SPEC.md](SPEC.md)，工作范围、边界与命令见 [AGENTS.md](AGENTS.md)，落地方案见 [docs/plans/implementation/README.md](docs/plans/implementation/README.md)，运行与演练说明见 [docs/operations.md](docs/operations.md)。

## 已实现范围

- **Incident API（FastAPI + SQLAlchemy/PostgreSQL）**：告警创建/按 fingerprint 并发去重、状态机、时间线、审批绑定（action + params hash）、过期校验、幂等请求、审计查询/JSONL 导出、Prometheus 文本指标；本地 SQLite 与 PostgreSQL 迁移均支持。
- **事件接入**：Alertmanager 与 Zabbix Webhook 规范化、大小限制、脱敏和去重，支持 `/api/v1/webhooks/alertmanager` 与 `/api/v1/webhooks/zabbix`。
- **统一 Action Wrapper**：固定 JSON 输入/输出、Action 注册表、JSON Schema、目标白名单、Shell 元字符拒绝、超时/退出码、日志脱敏与持久化幂等锁；以 Wrapper 纳管已有 `../06_vps_infra_lanshi-dev/scripts/`（不重写脚本）。
- **执行域 Runner**：Linux（Local/SSH 可选）、Docker（SDK，可注入测试客户端）、Kubernetes（Python Client，可注入测试客户端），均只接受注册操作与校验参数。
- **OpenClaw Adapter**：上下文脱敏与大小限制、调用 `/v1/responses` 可配置、严格 JSON Schema 验证、Action 白名单与本地风险/人工审批重判；拒绝未知 Action、非法输出与越权低风险声明。
- **人工审批回调**：notification-hub 通知模板、`actions + callback_url` 绑定、HMAC-SHA256 签名/时间窗/过期/幂等/绑定校验；confirm/cancel 映射 approve/reject，支持 takeover 与 close。
- **StackStorm Pack**：`aiops`（Incident/动作/审批/Rules/Orquesta workflows）与 `ops_ai`（`ops_ai.openclaw_diagnose`），含契约 JSON Schema。
- **Incident Dashboard**：只读故障中心、时间线、审批卡片、AI 摘要与审计查询；已拒绝/过期/非待审批动作不显示为可执行。
- **部署与治理**：`deploy/docker-compose.yml`（Incident API + PostgreSQL）、Dockerfile、StackStorm/OpenClaw/notification-hub 集成说明与迁移脚本。

## 目录结构

| 路径 | 说明 |
| --- | --- |
| `AGENTS.md` | 工作区范围、边界、权威命令与 BTAE 约定 |
| `SPEC.md` | 平台规格（SPEC-001）：意图、需求、行为、契约与验收条件 |
| `src/aiops/` | Incident API、Action Wrapper、Runners、AI Adapter、审批/回调、事件接入与迁移工具 |
| `tests/` | 正向/负向契约测试、并发去重、签名/过期/幂等、重启恢复与 PostgreSQL 集成测试 |
| `migrations/postgres/` | PostgreSQL 初始迁移（可重复执行） |
| `dashboard/` | 轻量 Incident Dashboard 静态应用（由 API 在 `/dashboard/` 托管） |
| `stackstorm/packs/` | StackStorm `aiops` 与 `ops_ai` Pack（actions/rules/workflows/schemas） |
| `deploy/` | Compose、Dockerfile、环境变量示例与 StackStorm 集成说明 |
| `docs/operations.md` | 运行、配置、迁移、备份/恢复演练、可观测性与回退说明 |
| `docs/plans/` | 任务记录、落地方案与 ADR 入口 |
| `engineering/` | EPE 治理配置与任务/证据记录 |
| `../06_vps_infra_lanshi-dev/` | 既有运维基础设施（`lanshi-dev` 分支，独立 Git 仓库），脚本纳管来源 |
| `../06_vps_infra_linxi-chat/` | 既有运维基础设施（`linxi-chat` 分支，独立 Git 仓库） |
| `../06_vps_infra_lanshi-dev/services/notification-hub/` | 已跟踪的 notification-hub 基线 |
| `linxi-chat-secrets.env`、`notification-callback-secret.txt` | 受保护敏感文件，禁止读取内容入档、提交或外传；真实密钥统一放 `.env` / `.env.local`（均已 gitignore） |

## 状态与边界

- 设计：`SPEC-001`、`docs/plans/implementation/` 架构/契约/组件文档与 ADR-001 已按仓库所有者 2026-12-21 指令标记为 `approved`。OpenClaw 版本/响应结构、StackStorm 镜像版本与生产灰度仍需负责人在部署前确认。
- 已落地：平台代码、契约测试、Pack、Dashboard 与部署模板；已跟踪 notification-hub 保持原样并复用。
- 真实主机、密钥、生产数据不进入仓库；AI 只提供分析与建议，执行必须经 Action 白名单和本地策略/审批。
- 安全：`../06_vps_infra_lanshi-dev/scripts/deploy.sh`、`init-certbot.sh`、`ufw-cloudflare.sh`、`upgrade-mihomo.sh` 及 Compose 生产操作会改动主机/容器/防火墙/证书，未经明确授权不要运行。

## 运行与测试

```bash
# 安装本地开发环境（Python 3.11+）
uv venv .venv
uv pip install --python .venv/bin/python -e '.[dev]'

# 全量测试（含契约、API、回调、Runners、Pack、Dashboard 与重启恢复）
.venv/bin/pytest

# 启动本地 Incident API（另有 docs/operations.md 与 deploy/ 说明）
AIOPS_DATABASE_URL=sqlite:///./data/aiops.db \
AIOPS_API_TOKEN=local-dev-token \
AIOPS_CALLBACK_SECRET=local-test-callback-secret \
.venv/bin/uvicorn aiops.main:app --host 127.0.0.1 --port 8080
```

PostgreSQL 部署先执行迁移 `python -m aiops.migrate --database-url "$AIOPS_DATABASE_URL"`，再启动 API；`deploy/docker-compose.yml` 已包含该步骤。notification-hub 仍是独立既有服务，其完整 `npm test` 需要运行环境中的可选 `better-sqlite3` 依赖；依赖无关的基线测试与平台兼容性测试见 [docs/operations.md](docs/operations.md)。
