---
schema_version: 1
id: ADR-002
type: ADR
name: "Multi-user access and multi-machine execution model"
design_status: approved
implementation_status: implemented
verification_status: pending
---

# ADR-002 — 多用户访问与多机器执行模型

Status: approved (repository owner explicit instruction in session, 2026-12-25; no EPE signature)
Decision owner: platform owner
Related: `SPEC-001`, `ARCH-001`, `TASK-005`, `ADR-001`

## 背景

当前平台以单一 `AIOPS_API_TOKEN` 访问 Incident API，以本机清单和本地
Action Wrapper 纳管脚本。实际使用场景是一位负责人管理三至四台机器，后续
需要把其他协作者接入，同时保持“AI 只分析、执行经白名单、敏感操作人工审批”
的边界。现有实现存在三个缺口：

1. 身份只有共享 Token，无法区分操作者、按角色授权或撤销单个用户的访问。
2. 机器只以自由文本 `target` 出现，没有统一机器注册表，也没有机器级脚本清单。
3. Wrapper 的脚本 Action 总是在控制机本地执行，`target` 不会选择对应机器的脚本。

## 需要决定的内容

1. 用户身份模型、Token 存储与 API 角色边界。
2. 机器注册表的权威来源、与 Incident/审计的关联方式。
3. 多机器脚本执行：按机器清单路由、本地/SSH 传输、完整性与幂等要求。
4. 盘点上报与旧版单 Token/本地模式的兼容策略。

## 约束

- 最小权限：AI 与自动化仍不能绕过 Action 白名单和审批；用户角色只控制平台
  API 操作，不直接授予生产 Shell。
- 现有脚本不复制、不重写；每台机器保持自己的清单、路径与 SHA-256。
- 不引入密码存储或第二套身份系统；Token 只存摘要，支持过期与撤销。
- 敏感值只以环境变量名引用，不进入仓库、数据库或审计明细。
- 旧版 `AIOPS_API_TOKEN`、`local`/`localhost` 目标与既有脚本测试必须继续可用。

## 候选方向

| 方向 | 优点 | 风险/代价 |
| --- | --- | --- |
| 环境变量配置多 Token | 实现快、无新表 | 无法撤销单个 Token，也无法记录操作者，不支持用户管理 |
| 数据库用户 + 摘要 Token + 角色（采用） | 可撤销、可过期、可审计，兼容旧 Token 作为管理员/服务身份 | 需要新增表与迁移，必须防止明文与越权 |
| 外部 OIDC/SSO | 企业级身份 | 当前单用户/小规模场景过重，且未部署外部 IdP |

机器方向：

| 方向 | 优点 | 风险/代价 |
| --- | --- | --- |
| 仅保存 `target` 自由文本 | 无 schema 变更 | 无法统一盘点、筛选、路由和审批目标 |
| 中央机器注册表 + 每机器脚本清单（采用） | 统一 Incident 作用域与执行路由，保留本机清单 | 需要部署配置文件与迁移；SSH 仍需最小权限账号 |
| 中央集中复制全部脚本到控制机 | 执行简单 | 违反“不复制、不重写脚本”，产生版本漂移 |

## 决策记录

提案（待仓库所有者批准）：

1. **身份**：新增 `users` 与 `user_tokens` 表。用户角色为 `admin`、
   `operator`、`viewer`；Token 随机生成，仅保存 SHA-256 摘要与短前缀，创建时
   返回一次明文。`AIOPS_API_TOKEN` 保持为部署/StackStorm 的服务管理员凭据。
   读接口允许任意已认证角色，Incident 写操作与审批要求 `operator` 或
   `admin`，用户/Token/机器管理要求 `admin`。使用用户 Token 时操作者自动取自
   认证主体；请求体中的 `operator`/`approved_by` 与之不一致时拒绝。
2. **机器**：新增 `machines` 与 `machine_inventories` 表，`machine_id` 为稳定
   英文 ID，记录地址、传输方式（`local`/`ssh`）、环境、标签、启停与心跳时间。
   机器配置文件 `AIOPS_MACHINE_REGISTRY` 作为部署路由配置，API 启动时将其
   元数据幂等同步到数据库；API 也可注册/更新机器。Incident 增加可选
   `machine_id`，显式传入时校验机器存在且启用，否则尝试按 target 匹配机器；
   Incident 列表与审计支持 `machine_id` 过滤，恢复工作流载荷携带 `machine_id`。
3. **执行路由**：Wrapper 读取 `AIOPS_MACHINE_REGISTRY`，把目标解析为机器身份。
   每台机器只加载自己的脚本清单；`local` 通过本地 Wrapper，`ssh` 通过可选
   `paramiko` 或可注入 SSH 工厂执行。远程执行先用 `sha256sum` 校验登记摘要，
   再以固定 argv 调用 `bash <script> ...`（每个参数单独 `shlex.quote`，不拼接
   用户命令）。清单中的脚本 Action 不得跨机器回退；禁用/未知机器与未登记
   Action 被拒绝；幂等键按机器 ID 归一化，别名重复调用不会重复执行。
4. **盘点**：`aiops-scripts` 输出可选 `machine_id`；每台机器可只读盘点后经
   `POST /api/v1/machines/{id}/inventory` 上报，平台保存校验后的报告摘要并更新
   `last_seen_at`。心跳接口只更新时间戳。
5. **审计**：新增 `platform_audit_events` 记录用户、Token、机器管理与盘点上报；
   不复用 Incident 事件表，不改动既有事件契约。所有明细经脱敏，不含 Token 明文。

## 后果

- 旧版单 Token、`AIOPS_SCRIPT_MANIFEST` 与本地目标在未配置机器注册表时行为
  不变；配置机器注册表后，目标必须是注册机器或其别名，除非仍显式在
  `AIOPS_ALLOWED_TARGETS` 中保留兼容目标。
- 真实 SSH 连通性、主机密钥策略、远程账号与密钥由部署环境负责；首版默认沿用
  现有 `paramiko` 连接方式，生产前需按主机密钥与最小权限要求复核。
- 机器配置文件与数据库机器记录需要保持一致；配置是路由来源，API 编辑的状态
  在下次启动同步时会被配置文件覆盖（除非另行决策）。

## 后续动作

- 仓库所有者评审并批准本 ADR 后才能将设计状态改为 `approved`。
- 生产部署前确定三至四台机器的 `AIOPS_MACHINE_REGISTRY`、SSH 账号/密钥引用、
  主机指纹校验策略与各机器脚本清单；不得在仓库内记录真实地址或密钥。
- 依据 `TASK-005` 完成本地测试、迁移检查、文档链接检查并记录证据。

## Railway 部署拓扑补充（draft, TASK-016）

仓库所有者提出：本项目通过 Railway Docker 部署，个人机器为 `lanshi-dev`
与 `lab`。据此拟定的部署边界（待所有者确认实际域名、服务名、机器地址和密钥）：

- Railway 运行中心控制面（Incident API + PostgreSQL + Dashboard），以根
  `railway.json` 选择 `deploy/Dockerfile`；镜像入口 `deploy/entrypoint.sh`
  在注入 `$PORT` 上监听，接受 `DATABASE_URL`/`AIOPS_DATABASE_URL`，对
  PostgreSQL 先执行幂等迁移再启动 uvicorn；Railway 不承载本机脚本执行。
- `lanshi-dev` 与 `lab` 作为两端机器：通过只读 `aiops-machine-report`、
  脱敏凭据扫描与心跳 CLI 向 Railway 推送状态；若启用自动修复，Action
  Wrapper/StackStorm/SSH Runner 仍独立部署在受控执行主机（例如 `lanshi-dev`
  运行本地 registry + runner，`lab` 为 SSH 目标/上报端），并继续遵守审批与
  白名单边界。
- 中心数据库中的机器记录（`lanshi-dev`、`lab`）用于盘点、Incident、Dashboard
  与用户 `machine_scope`；真实地址、SSH 账号和密钥引用由部署环境注入，不进入
  仓库。用户范围授权按 TASK-015 实现。
