---
schema_version: 1
id: ADR-007
type: ADR
name: "Architecture convergence: modular monolith, single execution pipeline, unified catalog"
design_status: approved
implementation_status: in_progress
verification_status: pending
---

# ADR-007 — 架构收敛：模块化单体、单执行管线与统一目录

Status: approved (repository owner explicit instruction in session, 2026-12-25; no EPE signature)
Decision owner: platform owner
Related: `SPEC-001`, `ARCH-001`, `ADR-001`, `ADR-003`, `ADR-004`, `ADR-005`, `ADR-006`

## 背景

平台在较短时间内完成了从基线到 Job 派发、全生命周期模块、实时流和飞书审批卡片的
演进，但新增能力主要以模块和路由的形式叠加在既有控制面周围，边界没有同步收敛。
当前可见的混乱来源：

1. **控制面文件持续膨胀**：`src/aiops/api.py` 与 `src/aiops/service.py` 仍同时承担
   路由、鉴权、事务、领域判断和多模块编排；新增的 jobs、automation、catalog、
   knowledge、secrets 等模块需要跨过这两个大文件接入，导致职责和依赖方向不清晰。
2. **执行路径并行**：`triage_worker` 旧直接执行分支、Job 租约拉取路径、可选的
   StackStorm recovery webhook、审批回调、Watchdog/Scheduler 触发并存；不同路径
   共享部分状态机但入口与副作用不一致，增加了漏执行、重复执行和排错难度。
3. **目录与配置概念混杂**：脚本 manifest、inventory policy、machine registry、
   Runbook 规则、应用配置、数据库中的 schedules/rollouts/knowledge/maintenance
   窗口分别维护；主动注册、被动扫描发现和策略排除之间的关系需要跨多个文件推导。
4. **状态存储分散**：控制面使用 PostgreSQL，执行面仍有本地 SQLite 状态
   （action idempotency、triage state）以及开发 SQLite；Incident、Approval、Job
   与通知结果之间缺少统一的事件/事务边界，排错时需要追踪多处状态。
5. **治理文档与实现进度漂移**：多个 ADR、TASK 和 SPEC 章节仍为草稿；部分已落地
   能力对应的设计仍标注 `draft`，历史任务记录与当前架构文档并存，增加了认知负担。

本 ADR 是对当前架构提出收敛方向的设计草案，不改变已经批准的 `ARCH-001` 和
`ADR-001` 的基线；在获得批准前不以此记录强行改写既有契约或迁移数据。

## 需要决定的内容

1. 控制面继续作为模块化单体演进，还是拆分为微服务/独立工作流引擎。
2. 执行路径如何收敛为单一路径，以及 Job 队列、StackStorm 和人工回调的职责边界。
3. 脚本/动作目录、策略排除、机器注册和运行时配置如何形成单一可版本化的目录模型。
4. 控制面与执行面的状态边界、事务边界、领域事件和迁移策略。
5. 文档、ADR、SPEC 与历史任务记录的收敛规则。

## 候选方向

| 方向 | 优点 | 风险/代价 |
| --- | --- | --- |
| **模块化单体 + 执行面分离（推荐）** | 保留单一部署和事务边界，同时用领域模块、路由和 Worker 明确依赖方向；迁移成本可控 | 需要先拆薄 `api.py`/`service.py`，清理并行执行分支和重复配置 |
| 拆分控制面微服务 | 模块可独立伸缩和部署 | 当前单负责人/少量主机场景下网络、数据库、事务、运维复杂度远高于收益 |
| 以工作流引擎为唯一核心 | 工作流语义集中 | 与 Job 租约、审批人工暂停、执行面 Agent 拉取重叠；引入第二套状态权威 |

## 推荐结构与原则

### 1. 模块化单体，控制面与执行面清晰分离

```text
Webhooks / Feishu / Dashboard / CLI
                │
        ┌───────▼────────┐
        │ API 适配层      │  按限界上下文拆分的 FastAPI routers
        │ auth / schema   │  只做请求校验、鉴权、调用用例
        └───────┬────────┘
                │
        ┌───────▼────────┐
        │ 应用用例层      │  intake / triage / approval / dispatch / report
        │ 事务与幂等边界  │  orchestration, domain events, outbox
        └───────┬────────┘
                │
        ┌───────▼────────┐
        │ 领域层          │  Incident 状态机、Job/Approval 规则、风险策略
        │ 纯逻辑，无 IO   │  不依赖 FastAPI / SQLAlchemy / httpx
        └───────┬────────┘
                │
        ┌───────▼────────┐
        │ 基础设施适配层  │  PostgreSQL、HTTP、Feishu、notification-hub、
        │                 │  Action Wrapper、Runners、主机侧 Agent
        └────────────────┘
```

- **控制面**：Incident API、审批、Job 队列/租约、状态机、审计、通知触发、
  配置目录和 Dashboard。控制面不持有生产 SSH 凭据。
- **执行面**：主机侧 Worker/Agent 通过出向 HTTPS 认领本机 Job，经 Action Wrapper
  校验后调用脚本或 Runner，并回传结果；不直接改控制面数据库。
- **AI 边界**：AI 只产生诊断、建议和风险判断；本地策略与人工审批通过后才生成执行
  授权，AI 不能直接触发副作用。
- **通知边界**：飞书/notification-hub 只负责消息展示和回调；审批状态仍以
  Incident API 为唯一权威。

### 2. 五个设计原则

1. **每个概念只有一个真相源**
   - Incident 生命周期：`incidents` + `incident_events` 状态机。
   - 审批：`incident_approvals` + 参数哈希绑定。
   - 执行任务与租约：`jobs` 表；Worker 只能通过 claim/lease 获取任务。
   - 机器状态：机器注册表和心跳/盘点上报。
   - 脚本与动作目录：版本化的 host catalog；扫描器只读发现，不自动注册。
   - 密钥真实值：外部 Secret 存储；平台只保存引用元数据。
   - 知识/复盘：`knowledge_entries`，明确 draft/approved 状态。
   出现两个地方都能修改同一状态时，优先删除一条路径。

2. **所有执行统一走一条 Job 管线**

   ```text
   告警 / 飞书 / 人工操作
           ↓
   Incident 创建/去重/维护窗/路由
           ↓
   审批或低风险管理策略
           ↓
   创建 Job → Worker 认领/续约 → Action Wrapper 校验 → 执行 → 回传结果
           ↓
   Incident 状态推进 → 审计/通知
   ```

   旧的 `triage_worker` 直接执行分支和 StackStorm recovery 分支应逐步收敛为兼容
   适配器；新功能不再直接执行 Action，也不再新增第二套编排入口。

3. **主动注册与被动发现分离**
   - 主机扫描只读发现脚本并与目录/策略比较，输出 `managed`、`ignored`、
     `unmanaged`、漂移等状态，不自动注册、不执行脚本。
   - 注册动作必须通过版本化目录声明（风险、审批、schema、argv、
     `rollback_action` 等），经评审后部署到目标机器。
   - 不适合作为 Action 的长驻服务入口、部署流水线、开发工具和缺失脚本，在策略中
     显式标记原因；主动注册、策略排除、扫描发现三者的关系应在一个目录模型内可查。

4. **配置与 Secret 按组件拆分并校验**
   - 将 `Settings` 拆分为 Incident API、Worker、执行域、通知、AI 等组件的配置对象；
     启动时校验，缺失即失败关闭。
   - Secret 只以引用名注入，不进入仓库、数据库明细、日志、AI 上下文或证据。
   - 功能开关记录 owner 和计划移除时间；废弃路径不长期保留双轨实现。

5. **跨模块协作用领域事件/Outbox，不靠隐式回调**
   - 例如 `IncidentCreated`、`ApprovalGranted`、`JobQueued`、
     `JobLeaseClaimed`、`JobCompleted`、`IncidentEscalated`。
   - 由应用用例写入事件表并同步/异步处理，避免一个 service 方法跨多个模块多次
     commit、隐藏副作用和难以重放。

### 3. 建议的模块依赖方向

```text
src/aiops/
  domain/            # 纯领域规则与状态机，无 IO
    incidents/
    approvals/
    jobs/
    catalog/
    automation/
    governance/
    ai_policy/
  app/               # 应用用例、事务/幂等/事件编排
    use_cases/
  api/               # FastAPI routers，按限界上下文拆分
    routers/
  workers/           # triage_worker / machine_agent / scheduler / watchdog
  execution/         # action_wrapper / runners
  integrations/      # feishu / notification / dsh_pi / ssh
  persistence/       # SQLAlchemy models、repository、迁移
```

约束：

- `api/routers` 不直接操作 SQLAlchemy，只调用应用用例。
- `domain` 不 import FastAPI、httpx、SQLAlchemy。
- `execution` 只依赖 Action 契约和目录驱动。
- `workers` 通过控制面 HTTP API 访问状态，不直接访问控制面数据库。
- `integrations` 不拥有 Incident/Job 状态。

### 4. 目录模型建议

将当前主机脚本 manifest 与 inventory policy 收敛为一个版本化 host catalog 文档
（或至少共享同一 schema/loader），至少包含：

- `roots`：允许扫描的只读根目录；
- `actions`：主动注册的 Action（脚本路径、SHA-256、风险等级、审批策略、schema、
  argv、回滚与前后检查 Action）；
- `ignored`：明确排除的路径/模式、分类和原因；
- `version`/`schema_version`：变更需要评审和可追溯。

机器注册表继续独立维护机器标识、地址、传输和部署作用域；不要把机器注册与脚本
目录混在同一文件中。

## 决策建议（待批准）

1. 采用模块化单体架构，不拆微服务，不引入第二套工作流引擎；控制面与执行面保持
   部署和信任边界分离。
2. 以 Job 队列为唯一自动化执行管线；StackStorm、旧 `triage_worker` 直接执行等
   路径收敛为兼容适配器后逐步移除。
3. 以版本化 host catalog 统一主动注册、策略排除和扫描根；扫描只读，不自动注册。
4. 先拆薄 `api.py`/`service.py` 并按领域迁移路由、用例和模型，再清理状态存储与
   迁移；每一步保持现有 HTTP 契约兼容。
5. 清理文档状态：已实现能力对应的 SPEC/ADR 由负责人评审收口，过期任务记录保持
   历史身份；当前架构只保留一份权威说明。

## 分阶段收敛计划

### 阶段 0：冻结新功能，建立现状清单

- 列出全部路由、后台任务、Worker 入口、定时任务、状态表和配置项。
- 标记并删除/归档确认废弃的旧路径、旧环境变量、旧 YAML 字段。
- 固化端到端验收：`告警 → Incident → 审批 → Job → Worker → 结果 → 关闭`。

### 阶段 1：统一执行链

- 保留 Job 队列为主路径；迁走 `triage_worker` 的直接执行逻辑。
- StackStorm/notification-hub 只作为可选适配器，不再改变控制面状态事实。
- 验收：任何自动化执行都能在 `jobs` 与 Incident 时间线看到完整生命周期。

### 阶段 2：统一目录与策略模型

- 合并/收敛 host manifest 与 inventory policy 的加载和校验。
- 扫描结果与 policy 忽略、manifest 注册在同一视图中可解释。

### 阶段 3：拆分控制面大文件

- 按 incidents、approvals、machines、jobs、catalog、automation、governance、
  auth 等路由域拆分 `api.py`。
- 按用例拆分 `service.py`，统一鉴权、幂等、事务和审计边界。
- 再拆分 `models.py` 与 repository，补迁移和契约测试。

### 阶段 4：状态与数据库治理

- 收敛本地 SQLite 状态，控制面状态统一进入 PostgreSQL；保留执行面必要的短期
  幂等状态但有明确归属和清理策略。
- 整理表命名、索引、迁移基线与回滚测试；引入事件/Outbox。

### 阶段 5：文档与治理收口

- 对 draft SPEC/ADR/TASK 做状态审计：批准、标记 superseded 或归档。
- 保留一份当前架构说明和历史证据引用，减少重复/相互矛盾文档。

## 不做什么

- 不在当前规模下拆微服务或引入 Kubernetes 编排平台。
- 不同时维护两套权威工作流/队列状态；不让 AI 直接执行任意 Shell 或绕过审批。
- 不把新功能继续直接堆入 `api.py` / `service.py`。
- 不自动把扫描发现脚本注册为可执行 Action。
- 不把密钥真实值写入仓库、数据库、日志、AI 上下文或证据。

## 后果与风险

- 迁移期间需要保留部分兼容入口，可能短期存在新旧两套代码路径；必须以删除旧路径
  的验收条件约束，避免兼容层永久化。
- 拆分控制面大文件会产生较大的 diff，应先建立端到端行为和契约测试基线。
- 目录合并需要处理已有机器 manifest/policy 与绝对路径差异；不能在未验证前切换
  生产执行路径。
- 文档收口涉及历史 TASK/ADR 状态，必须由仓库所有者确认，不由编码代理代写
  `approved` 或批准签名。

## 后续动作

- 仓库所有者评审本 ADR 并记录批准后，再按阶段 0–5 建立实现任务与 ChangeSet。
- 阶段 1 前先确认 Job 管线对旧 `triage_worker` 与 StackStorm 兼容路径的取舍。
- 架构收敛任务不得顺带扩展业务功能；每阶段完成后运行全量测试、文档检查和对应
  EPE 验证。

## 实施进度（TASK-046）

- 阶段 0：已建立现状清单，确认 `api.py` / `service.py` 大文件、混合状态存储、
  多执行入口和多份目录配置；未承诺功能开关清理的全部变更。
- 阶段 1（完成）：真实 Worker 的 `from_settings` 要求 `AIOPS_TRIAGE_MACHINE_ID`；
   低风险修复统一走 `POST /api/v1/jobs` / claim 管线，不再在 Worker 内直接调用
   Action Wrapper；无 Job 接口的旧直接执行代码路径已删除。
- 阶段 2（完成）：新增 `src/aiops/infrastructure/host_catalog.py` 与 inventory CLI
   `--catalog`，统一加载 `roots` / `actions` / `ignored` 并复用旧 manifest/policy
   校验；旧 manifest/policy 双文件输入继续兼容；`build_default_registry`、
   `machine_report`、`machine_agent` 与机器级 `machine_router` 均支持统一 catalog
   （机器注册条目 `catalog` 与 `manifest` 互斥，本地回退优先级 `host_catalog` >
   `script_manifest`）。
- 阶段 3（路由层、service/models 与目录分层完成）：operations、identity/users、
   machines/inventory、incidents/approval/transition、audit、webhooks/Feishu/callbacks
   路由已拆到 `src/aiops/interfaces/http/*_api.py`；`service.py` 按用例拆成
   `src/aiops/application/services/` 下的 base/intake/lifecycle/execution/callbacks mixin，
   `models.py` 按领域拆成 `src/aiops/infrastructure/persistence/` 下的 core/operations/
   governance。实现迁入 `src/aiops/contracts/`、`src/aiops/domain/`、`src/aiops/application/`、`src/aiops/interfaces/`、
   `src/aiops/infrastructure/`、`src/aiops/workers/` 分层目录；旧顶层路径保留兼容 shim，依赖方向由
   `tests/test_layered_architecture.py` 校验。
- 阶段 4（状态与数据库治理推进）：OutboxEvent 与迁移 `0012_outbox_events.sql` 已
   落地，Job 生命周期写入事务性 outbox 事件；新增 `OutboxDispatcher` 按事件
   `published_at` 至少一次投递/失败隔离/重试；明确 PostgreSQL 为控制面权威存储，
   本地 `action_state.db`/`triage_state.db` 仅保留执行面短期状态并在启动时按
   `AIOPS_ACTION_STATE_RETENTION_DAYS`（默认 30）/`AIOPS_TRIAGE_STATE_RETENTION_DAYS`
   （默认 7）清理终态记录，stale `in_progress` 保留待人工检查；新增连续编号、
   事务包装、ORM 表覆盖、Outbox schema/索引和显式回滚脚本测试
   （`tests/test_migration_baseline.py`、`tests/test_state_boundary.py`、
   `tests/test_outbox_dispatch.py`）。Outbox 事件覆盖 Job 生命周期、Incident
   状态迁移和 Approval 请求/决定；可选 API 后台 Outbox 消费线程已接入
   （`AIOPS_OUTBOX_DISPATCH_ENABLED`，默认关闭），默认记录脱敏事件元数据并按
   `AIOPS_OUTBOX_RETENTION_DAYS` 清理已发布记录。
- 兼容入口收口：生产 `deploy/entrypoint.sh`、`deploy/agent/entrypoint.sh`、
  `deploy/triage-worker.Dockerfile`、`pyproject.toml` console scripts 与
  `docs/operations.md` 命令已迁到分层 canonical 模块路径；旧顶层路径仅作为
  外部兼容 shim 保留，由 `tests/test_layered_architecture.py` 校验。
- 阶段 5（所有者已批准收口）：在 ADR 入口记录完整状态审计表；按仓库所有者会话
  指令（2026-12-25）将 6 份 ADR、7 个 SPEC 章节和 43 份 TASK 文档标记为
  `design_status: approved`，并将 `ADR-002` 的实现状态修正为 `implemented`；
  `tests/test_governance_status.py` 校验索引与 frontmatter 同步。未生成 EPE 签名
  审批记录，批准依据为所有者会话明确指令。
