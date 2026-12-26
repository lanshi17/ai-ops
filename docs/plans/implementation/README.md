# Unified AIOps 平台落地方案

Status: approved
Related: `SPEC-001`, `ARCH-001`, `TASK-002`, `CHANGE-002`
Design approval: approved by repository owner instruction (2026-12-21)

本目录把 `SPEC.md` 中的统一 AIOps 平台规格拆成可实施的设计包。后续平台代码、部署清单和测试证据都应从这里选择对应的边界和阶段，避免先写实现再补契约。

## 目录

| 编号 | 文档 | 用途 | 主要输出 |
| --- | --- | --- | --- |
| 01 | [范围与治理](01-scope-and-governance.md) | 固定目标、边界、需求映射和决策规则 | 需求追溯表、责任边界、决策清单 |
| 02 | [目标架构](02-target-architecture.md) | 描述控制面、执行域、信任边界和数据流 | 组件边界、部署单元、依赖顺序 |
| 03 | [契约目录](03-contracts/README.md) | 先定义跨组件输入、输出、状态和认证 | 契约版本、错误语义、幂等约束 |
| 04 | [组件实施方案](04-components/README.md) | 逐组件拆分代码、配置、测试和责任 | 组件任务、目录建议、完成条件 |
| 05 | [阶段交付计划](05-delivery-phases.md) | 安排从基线到灰度发布的阶段和门禁 | P0 至 P5 交付包、入口/出口条件 |
| 06 | [验证与发布](06-verification-and-rollout.md) | 把 AC-1 至 AC-11 转成测试、演练和回退 | 验证矩阵、负向控制、发布清单 |
| 07 | [运维与治理](07-operations-and-governance.md) | 定义密钥、审计、备份、可观测性和职责 | 日常运行要求、审计字段、应急边界 |
| 08 | [ADR 入口](08-decisions/README.md) | 集中管理尚未批准的架构选择 | ADR-001 起的决策记录 |

## 推荐执行顺序

```text
SPEC-001
  -> 01 范围与治理
  -> 02 目标架构
  -> 03 契约冻结
  -> 08 ADR 决策
  -> 04 组件实施
  -> 05 阶段交付
  -> 06 验证与灰度
  -> 07 运维交接
```

每一步都要保留四种状态。设计状态使用 `draft`、`reviewed`、`approved`，实现状态使用 `not_started`、`in_progress`、`implemented`，验证状态使用 `pending`、`passed`、`failed`，证据状态使用 `valid`、`stale`、`invalid`、`unknown`。没有记录的负责人批准时，不能把设计写成 `approved`。

## 阶段总览

| 阶段 | 目标 | 依赖 | 出口门禁 |
| --- | --- | --- | --- |
| P0 基线 | 确认代码来源、部署边界和 ADR | `SPEC.md`、外部脚本与通知服务接口约定 | 基线清单、ChangeSet、ADR 草案 |
| P1 事件核心 | 建立 Incident API、状态机、时间线和去重 | P0、Incident 契约 | API 契约测试、数据库迁移检查 |
| P2 确定性自动化 | 建立 StackStorm pack、Action Wrapper、健康检查 | P1、Action 契约 | 正向/负向 Action 测试、幂等测试 |
| P3 AI 与人工审批 | 接入 OpenClaw 和 notification-hub 回调 | P1、P2、AI/审批契约 | Schema 拒绝测试、签名/过期/审批绑定测试 |
| P4 执行域 | 接入 Linux、Docker、Kubernetes 执行器 | P2、最小权限配置 | 隔离测试、超时测试、故障注入 |
| P5 灰度运行 | Dashboard、监控、备份、演练和回退 | P1 至 P4 | 重启恢复、审计查询、灰度回退演练 |

## 使用约定

- 组件实现前先更新对应契约和组件文档，再创建代码任务。
- 每个实现任务引用这里的稳定 ID，并把测试和证据写回任务记录。
- 真实主机、密钥、生产数据和副作用部署命令不进入本目录。
- 计划中的命令标为 `planned`。只有真实运行并记录退出码后才能写 `passed`。
- 外部运维脚本与 notification-hub 服务由部署环境提供，通过配置和 HTTP 接口接入，不在本仓库维护副本。

## 实现基线（owner 指令下落地，未改变设计批准状态）

2026-12-21 按仓库所有者要求开始实现，实际路径与设计映射如下；`SPEC-001`、
架构文档与 ADR-001 已按仓库所有者指令标记为 `approved`：

| 设计单元 | 实现路径 | 验证 |
| --- | --- | --- |
| P1 Incident 核心 | `src/aiops/interfaces/http/api.py`、`src/aiops/application/services/`、`src/aiops/infrastructure/persistence/`、`src/aiops/domain/`、`src/aiops/infrastructure/security.py`、`migrations/postgres/0001_initial.sql` | `tests/test_incident_api.py`、`tests/test_persistence.py` |
| 事件规范化 | `src/aiops/interfaces/http/ingest.py` | `tests/test_ingest.py` |
| P2 Action Wrapper / 脚本纳管 | `src/aiops/infrastructure/execution/action_wrapper/`（脚本目录 `<AIOPS_REPOSITORY_ROOT>/scripts` 由部署环境提供） | `tests/test_action_wrapper.py` |
| P2 StackStorm Pack | `stackstorm/packs/aiops/` | `tests/test_pack_and_dashboard.py` |
| P3 OpenClaw Adapter | `src/aiops/infrastructure/integrations/ai/`、`stackstorm/packs/ops_ai/` | `tests/test_ai_adapter.py` |
| P3 notification-hub 人工审批 | `src/aiops/infrastructure/integrations/approvals/`、`/api/v1/callbacks/notification-hub` | `tests/test_approval_callback.py` |
| P4 执行域 Runners | `src/aiops/infrastructure/execution/runners/` | `tests/test_runners.py` |
| P5 Dashboard / 审计 / 重启恢复 | `dashboard/`、`/api/v1/audit/events`、幂等存储 | `tests/test_pack_and_dashboard.py`、`tests/test_persistence.py` |
| 部署与运维 | `deploy/`、`docs/operations.md`、`README.md` | 文档链接/路径检查与 Compose 配置检查 |
| 多用户/多机器扩展（draft TASK-005） | `src/aiops/application/identity.py`、`src/aiops/application/machines.py`、`src/aiops/infrastructure/machine_config.py`、`src/aiops/application/platform_audit.py`、`src/aiops/infrastructure/execution/action_wrapper/machine_router.py`、`migrations/postgres/0002_multi_user_machines.sql` | `tests/test_multi_user_machine.py`、`tests/test_machine_actions.py`、`tests/test_persistence.py` |

实际实现决策记录在 [ADR-001](08-decisions/ADR-001-platform-boundaries.md) 的
“实现记录”节；未完成的 ADR 确认和真实部署演练仍属于后续治理动作。
