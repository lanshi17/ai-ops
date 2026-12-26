---
schema_version: 1
id: ADR-004
type: ADR
name: "Full-lifecycle operations and governance modules"
design_status: approved
implementation_status: in_progress
verification_status: pending
---

# ADR-004 — 全生命周期运维与治理模块

Status: approved (repository owner explicit instruction in session, 2026-12-25; no EPE signature)
Decision owner: platform owner
Related: `SPEC-001`, `ARCH-001`, `ADR-003`, `TASK-043`

## 背景

ADR-003 打通了 Job 派发、告警生命周期、SSH 主机指纹与 Watchdog 的 P0 闭环。
按评审修订路线图，P1 需要把被动救火升级为全生命周期运维（诊断上下文采集、
资产/服务目录、定时运维与批量发布、变更与回滚配对），P2 需要补齐知识复盘、
密钥/破窗治理与可观测性。

## 决策

1. **诊断上下文采集**：在主机侧 Worker 内实现 `DiagnosticContextCollector`，
   仅运行固定 argv 的只读 Linux/Docker/Kubernetes 模板，参数先经既有名称校验；
   输出脱敏并限字节/条目，作为 `diagnostic_context` 注入 AI 上下文。默认关闭，
   配置项 `AIOPS_DIAGNOSTIC_CONTEXT_*` 启用；采集失败不阻断分诊。
2. **资产/服务目录**：扩展盘点报告可携带 `services`、`listening_ports`、
   `containers`、`certificates`、`dependencies`（及别名），控制面提供
   `/api/v1/catalog/*` 聚合与快照间目录漂移查询；仍复用机器清单/上报鉴权边界。
3. **定时运维与批量发布**：新增 `scheduled_ops` 与 `batch_rollouts` 表及
   `automation.py`。集中 Cron 调度只允许已注册、低风险、`auto_execute` 且非人工
   审批 Action，将到期操作转为 Job；批量发布按金丝雀 → 分批放量推进，每批 Job
   全部成功才进入下一批，任一失败/取消/过期即熔断并把后续批次保持未发单。
4. **变更与回滚配对**：新增 `change_records` 表与 `/api/v1/changes`、Incident
   关联变更查询；Action/Manifest 元数据支持 `rollback_action`、`pre_check_action`、
   `post_check_action`。高危写 Action 未声明回滚配对被 Wrapper/Manifest 校验拒绝
   （既有内置高风险管理脚本保留兼容执行）。
5. **知识库与复盘**：新增 `knowledge_entries` 与 `/api/v1/knowledge`；关闭的
   Incident 可生成幂等复盘草稿（时间线/AI 诊断/人工处理方向/最终解法），管理员
   审核后 `approved`；Worker 只检索 approved 知识并注入 AI 上下文。
6. **密钥与破窗**：新增 `secret_references` 与 `break_glass_grants` 表；仅保存
   Secret 引用元数据（名称/后端/负责人/到期轮换），不存储或返回值；破窗需不同
   管理员双人审批、到期失效，请求/审批/使用/撤销均写平台审计事件。
7. **可观测性**：`Metrics` 增加直方图（分桶/sum/count），并记录 Incident 关闭
   耗时、AI 诊断延迟、审批等待与 Job 执行耗时；控制面继续按领域模块拆分。

## 后果

- 新增迁移 `0009_p1_operations.sql`、`0010_p2_governance.sql`；旧库需顺序执行。
- 诊断上下文与破窗/密钥元数据均不绕过 Action Wrapper、风险策略与审批边界；
  Secret 值仍由部署环境/外部 Vault 持有，平台仅登记引用。
- 定时/批量操作只允许本地策略判定可自动执行的低风险 Action；中高风险仍走人工
  审批。高危自定义/manifest 写 Action 必须声明回滚配对。
- Dashboard 仍未引入 SSE/WebSocket 实时流与交互式飞书审批卡片，属于后续
  ChatOps/前端迭代。
