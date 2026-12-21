# Unified AIOps Platform Agent Charter

Scope: 本工作区用于把散落在各机器/项目中的运维脚本与配置集中整理，建设统一 AI 运维平台（Unified AIOps Platform），实现“脚本 → Agent 接入 → 人工接入”的故障处理闭环。本仓库承载平台设计、治理文档与后续平台代码；生产主机、真实密钥和线上数据不在仓库内。详细规格见 `SPEC.md`，计划与模板见 `docs/plans/`。

## Precedence

当来源冲突时按以下顺序执行，并记录冲突而非静默选择：

1. 仓库所有者针对当前任务的明确指令或批准。
2. 本 `AGENTS.md`（范围、命令、边界）。
3. `SPEC.md`、架构与契约文档。
4. 任务记录与计划（`docs/plans/`）。
5. 编码代理协议默认规则（BTAE v2）。

## Repository map

| 区域 | 路径 | 说明 |
| --- | --- | --- |
| 平台规格 | `SPEC.md` | 统一 AIOps 平台意图、行为、契约与验收条件 |
| 计划与模板 | `docs/plans/` | 任务记录模板、ADR 模板 |
| EPE 治理配置 | `engineering/` | `epe init` 生成的 `engineering/epe.yaml`、policies、workflows、templates 与任务/证据目录 |
| 既有运维基础设施（lanshi-dev 分支） | `../06_vps_infra_lanshi-dev/` | 独立 Git 仓库（`lanshi-dev` 分支）：Linux/Docker 配置、nginx、compose 与 `../06_vps_infra_lanshi-dev/scripts/` 运维脚本；脚本纳管来源 |
| 既有运维基础设施（linxi-chat 分支） | `../06_vps_infra_linxi-chat/` | 独立 Git 仓库（`linxi-chat` 分支）：Node 37 `linxi.chat` 部署配置与脚本；原 `my_vps_infra` 仓库已按分支拆分为这两个目录 |
| 既有通知服务（当前实现） | `../06_vps_infra_lanshi-dev/services/notification-hub/` | 已跟踪版本：MagicPush 网关，支持 `actions` 确认/取消与 HMAC 签名回调，用于人工接入 |
| 平台代码 | 尚未创建 | StackStorm packs、OpenClaw adapter、Incident API 等待建；落地路径先在 ADR/任务记录中确定 |
| 工作区密钥 | `linxi-chat-secrets.env`、`notification-callback-secret.txt` | 敏感文件，禁止读取内容入档、禁止提交、禁止外传 |

## Authoritative commands

以下命令来自已检查的 manifest/脚本/README；未列出的命令视为不存在，不要编造。平台组件（StackStorm/OpenClaw/Incident API）当前未安装、无 manifest，相关命令待实现后补充。

| 目的 | 命令 | 依据 |
| --- | --- | --- |
| notification-hub 单元测试（已跟踪副本） | `cd ../06_vps_infra_lanshi-dev/services/notification-hub/gateway && npm test` | `../06_vps_infra_lanshi-dev/services/notification-hub/gateway/package.json` |
| notification-hub 集成测试 | `cd ../06_vps_infra_lanshi-dev/services/notification-hub && ./scripts/test.sh`（或 `--compose`） | `../06_vps_infra_lanshi-dev/services/notification-hub/scripts/test.sh` 与 README 第 8 节 |
| notification-hub 本地启动/停止 | `cd ../06_vps_infra_lanshi-dev/services/notification-hub && ./scripts/start.sh`；停止：`cd ../06_vps_infra_lanshi-dev/services/notification-hub && ./scripts/stop.sh` | `../06_vps_infra_lanshi-dev/services/notification-hub/scripts/start.sh`、`../06_vps_infra_lanshi-dev/services/notification-hub/scripts/stop.sh` |
| 基础设施部署 | `cd ../06_vps_infra_lanshi-dev && ./scripts/deploy.sh [--init]` | `../06_vps_infra_lanshi-dev/scripts/deploy.sh` 与 `../06_vps_infra_lanshi-dev/README.md` |
| 统一通知客户端 | `cd ../06_vps_infra_lanshi-dev && ./scripts/notify.sh <info\|success\|warning\|error> <标题> [内容]` | `../06_vps_infra_lanshi-dev/scripts/notify.sh` |
| 证书初始化 | `cd ../06_vps_infra_lanshi-dev && ./scripts/init-certbot.sh [staging]` | `../06_vps_infra_lanshi-dev/scripts/init-certbot.sh` |
| mihomo 升级 | `cd ../06_vps_infra_lanshi-dev && ./scripts/upgrade-mihomo.sh [--check-only]` | `../06_vps_infra_lanshi-dev/scripts/upgrade-mihomo.sh` |
| Compose 状态/日志/重启 | `cd ../06_vps_infra_lanshi-dev && docker compose ps` / `logs -f [service]` / `restart [service]` | `../06_vps_infra_lanshi-dev/README.md` 常用操作 |
| 文档链接/路径检查 | `python3 /home/lanshi/.agents/skills/btae-coding-agent/scripts/check-docs-links.py <md paths>` | BTAE skill §6.4（本机 local-only） |

## Boundaries

- 受保护路径（需明确批准才能修改/执行）：`linxi-chat-secrets.env`、`notification-callback-secret.txt`、`**/.env`、`**/.env.local`、`**/.env.*.local`、`**/config/channels.yaml`、`**/data/**`、`**/certs/**`、`**/nginx/ssl/**`、`../06_vps_infra_lanshi-dev/.secrets-scan-ignore`、`../06_vps_infra_lanshi-dev/services/tempmail/`（git submodule）。真实密钥统一保存在 `.env` 或 `.env.local`（均已 gitignore，禁止提交）。
- 生产副作用脚本：`../06_vps_infra_lanshi-dev/scripts/deploy.sh`、`../06_vps_infra_lanshi-dev/scripts/init-certbot.sh`、`../06_vps_infra_lanshi-dev/scripts/ufw-cloudflare.sh`、`../06_vps_infra_lanshi-dev/scripts/upgrade-mihomo.sh` 与 compose 操作会改主机/容器/防火墙/证书；未经明确授权不要运行。
- 禁止：提交密钥/Token/真实配置；破坏性 git 操作；生产数据访问；越权网络副作用；让 AI 直接获得任意生产 Shell。
- AI 边界：AI 只做分析、建议与风险判断；执行必须经 StackStorm 白名单 Action；中高风险必须人工审批；AI 输出为非可信输入，须本地 Schema 与策略复核。
- 受保护 CI：当前仓库无 CI 配置；如后续添加，不直接修改受保护工作流文件，改为在报告中给出补丁并标记 `local-only`。
- EPE CLI：已安装 `btae-epe 0.1.0`（`/home/lanshi/.local/bin/epe`，指向 `/mnt/data/Projects/Systems/01_btae/.venv/bin/epe`）；`epe init` 已生成 `engineering/` 治理配置并跳过已有 `AGENTS.md`。任务声明使用 `CHANGE-` 记录并由 `epe changeset` 检查，完成时运行 `epe check` / `epe verify`。

## Workflow and evidence

- 按 BTAE v2 工作：每个任务记录声明 `Protocol: v2`、`Tooling: repo-native (client=..., date=YYYY-MM-DD)`、`Type`、`Tier`。
- 多文件或契约/权限变更先设计（`SPEC.md` / ADR / 任务记录），再实现；低风险单文件修复需复现与检查。
- 记录精确命令、cwd、UTC 时间、退出码、预期退出码与结果；`passed` 是已记录事实，不是主观判断；负向控制需声明 `expected_exit_code`。
- 指纹使用 BTAE 规范输入清单格式；证据记录与所在任务记录不进入自身清单；`/tmp` 等临时产物标 `ephemeral: true`，不能单独支撑门禁。
- 四个状态分开：设计 `draft/reviewed/approved`、实现 `not_started/in_progress/implemented`、验证 `pending/passed/failed`、证据 `valid/stale/invalid/unknown`。
- 绝不代写 `approved`、批准签名或 `valid`；只记录真实运行结果；文档改动运行链接/路径检查器。
- 提交只包含任务声明的文件；不 `git add -A`；未知改动属于用户，适配而不回退。

## Conventions

- 实体 ID：`REQ-`、`SPEC-`、`ARCH-`、`MOD-`、`COMP-`、`CLASS-`、`CONTRACT-`、`TASK-`、`CHANGE-`、`EVIDENCE-`、`ADR-`（稳定英文 ID，移动文件不改身份）。
- 计划与模板放在 `docs/plans/`；复用已有文档，不新增一文件一文档。
- 脚本纳管原则：不重写现有脚本；用统一 Wrapper 转成 Action，统一输入/输出 JSON、退出码、超时、日志、错误处理与幂等约定。
- 平台原则：不重复建设 AI Agent / 人工通知服务 / 第二套工作流引擎；所有故障统一 Incident ID；所有自动化执行经过 StackStorm。
