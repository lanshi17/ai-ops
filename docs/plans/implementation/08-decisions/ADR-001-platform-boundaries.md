---
schema_version: 1
id: ADR-001
type: ADR
name: "Platform code boundaries and deployment topology"
design_status: approved
implementation_status: implemented
verification_status: passed
---

# ADR-001 — 平台代码边界与部署形态

Status: approved
Decision owner: platform owner
Decision approval: approved by repository owner instruction (2026-12-21)
Related: `ARCH-001`, `TASK-002`

## 背景

平台代码尚未创建。仓库已经包含 `SPEC.md`、治理配置、既有 `../06_vps_infra_lanshi-dev/` 独立仓库和已跟踪 notification-hub。StackStorm packs、OpenClaw Adapter、Incident API 和 Dashboard 的落地目录需要在开始实现前固定。

## 需要决定的内容

1. 平台代码放在当前仓库的哪个根目录，是否按 platform/、packs/、services/ 分层。
2. Incident API、OpenClaw Adapter 和 Dashboard 使用的语言、构建工具和测试约定。
3. StackStorm pack、Incident API、PostgreSQL 和 OpenClaw 的本地 Compose 或分服务部署边界。
4. `../06_vps_infra_lanshi-dev/services/notification-hub/` 以子目录、外部部署还是 API 依赖接入。
5. 版本发布、配置注入、Secret 引用和备份责任如何划分。

## 约束

- StackStorm 是唯一工作流引擎。
- 现有运维脚本通过 Wrapper 纳管，不重写脚本。
- OpenClaw 只承担分析和建议，执行权限由本地策略和 StackStorm 控制。
- 人工通知复用已跟踪 notification-hub。
- 真实密钥、生产数据和副作用部署不进入本仓库文档或代码。

## 候选方向

| 方向 | 优点 | 待验证风险 |
| --- | --- | --- |
| 同仓库分层目录 | 追溯集中，任务和契约容易一起评审 | 需要明确与 `06_vps_infra_lanshi-dev` 独立仓库的边界 |
| 独立平台仓库 | 部署权限和版本边界清晰 | 当前规格、治理和实现追溯会跨仓库 |
| 先建立最小 Incident API，再接 StackStorm pack | 可先冻结核心契约和数据模型 | 初期需要临时的集成替身 |

## 决策记录

决策：批准同仓库分层目录（`src/aiops/` 平台代码、`tests/` 测试、`migrations/` 迁移、`dashboard/` Dashboard、`stackstorm/packs/` Pack、`deploy/` 部署模板），并采用以下边界与约定。

批准记录：仓库所有者于 2026-12-21 明确指令将本 ADR 连同 `SPEC-001` 和架构文档标记为 `approved`。

1. 同仓库分层目录：Python 包位于 `src/aiops/`（EPE `code_roots: src`），测试在 `tests/`，PostgreSQL 迁移在 `migrations/postgres/`，Dashboard 在 `dashboard/`，StackStorm packs 位于 `stackstorm/packs/aiops` 与 `stackstorm/packs/ops_ai`，部署模板在 `deploy/`。
2. 语言与测试：Incident API、Adapter、Wrapper 使用 Python 3.11+、FastAPI、Pydantic v2、SQLAlchemy 2、httpx、jsonschema、pytest；通知模板与 notification-hub 校验兼容性使用 Node 内置测试与校验脚本交叉验证。
3. 部署边界：`deploy/docker-compose.yml` 只编排 Incident API 与 PostgreSQL；StackStorm、OpenClaw、已跟踪 notification-hub 与 Runner 主机仍为独立部署/信任单元，通过 URL 与 Secret 注入接入。StackStorm 镜像版本和编排在部署前另行确认，不在本 ADR 中固定。
4. notification-hub 以已跟踪的 `../06_vps_infra_lanshi-dev/services/notification-hub/` 为基线，通过 `/notify` 与 HMAC 回调接入；其 confirm/cancel 能力映射为 approve/reject，平台回调仍重新校验动作与参数摘要。
5. Secret 仅以环境变量名/引用记录；本地与测试只使用临时夹具值，生产备份恢复目标与灰度阈值在后续运维确认。
6. OpenClaw `/v1/responses` 路径、Agent ID 和响应结构保持可配置并通过固定夹具测试；上线前仍按 `SPEC.md` 验证实际部署版本。

理由：上述边界支撑统一 Incident 状态、确定性修复优先、AI 仅分析与建议、人工审批与执行域隔离，并已在本地测试、PostgreSQL 集成、文档检查与 Compose 配置检查中验证；剩余生产部署参数按后续动作确认。

## 后续动作

- 记录 OpenClaw 当前版本和接口验证结果。
- 确定生产 StackStorm 镜像版本、备份恢复目标和灰度阈值。
- 确定本地测试依赖和 CI 保护范围。
- 将批准后的决定同步到 [目标架构](../02-target-architecture.md)、[组件实施方案](../04-components/README.md) 和后续任务记录。
