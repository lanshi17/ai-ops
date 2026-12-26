---
schema_version: 1
id: ADR-003
type: ADR
name: "Job dispatch, lease-based pull execution, and alert lifecycle ownership"
design_status: approved
implementation_status: in_progress
verification_status: pending
---

# ADR-003 — 统一 Job 派发与主机侧拉取执行

Status: approved (repository owner explicit instruction in session, 2026-12-25; no EPE signature)
Decision owner: platform owner
Related: `SPEC-001`, `ARCH-001`, `ADR-001`, `ADR-002`, `TASK-042`

## 背景

现有控制面在审批通过后把 Incident 置为 `REMEDIATING` 并只回调
`AIOPS_STACKSTORM_RECOVERY_WEBHOOK_URL`；未部署 StackStorm 时，主机侧
`triage_worker` 只轮询 `RECEIVED`/`AI_ANALYZING`，已批准动作不会执行。
同时 HTTP 告警按全表永久 `(source, fingerprint)` 去重，`resolved` 事件被丢弃，
审批过期与机器离线没有主动巡检，SSH Runner 使用 `AutoAddPolicy()` 未校验主机
指纹。

## 决策

1. **控制面统一 Job 模型**：新增 `jobs` 表与 `/api/v1/jobs`、
   `/api/v1/machines/{machine_id}/jobs/claim`、`/api/v1/jobs/{job_id}/heartbeat`、
   `/api/v1/jobs/{job_id}/complete`、`/api/v1/jobs/{job_id}/fail`、
   `/api/v1/jobs/{job_id}/cancel`。Job 状态为 `QUEUED`、`CLAIMED`、`RUNNING`、
   `SUCCEEDED`、`FAILED`、`CANCELED`、`EXPIRED`，携带 `incident_id`、
   `machine_id`、`action`、`params`、`params_hash`、租约令牌摘要、租约到期时间、
   最大尝试次数与结果摘要。
2. **出向拉取 + 租约**：主机侧 `triage_worker` 通过出向 HTTPS 认领本机 Job，
   认领时服务端原子写入租约；Worker 执行期间续约，完成/失败带租约令牌回传；
   租约过期由服务端回收重排（达到最大尝试次数则 `EXPIRED`）。多 Worker 不会
   重复执行同一有效租约下的 Job。
3. **统一执行入口**：人工审批通过、AI 低风险自动修复、确定性 Runbook 路由与
   手动单机操作都生成 Job。主机侧 Worker 认领后仍通过现有 `ActionWrapper`
   完成 Schema/白名单/风险/完整性与幂等校验并执行，控制面不持有生产 SSH 凭据。
   `machine_agent` 容器继续保持只读上报与心跳，不执行运维脚本。
4. **StackStorm 兼容**：保留 `AIOPS_STACKSTORM_RECOVERY_WEBHOOK_URL` 作为
   可选兼容回调；未配置时不再阻塞执行。新部署以 Job 派发为主路径。
5. **告警生命周期**：`(source, fingerprint)` 唯一性仅约束未关闭/未抑制的活跃
   Incident（partial unique index），`resolved` 事件按 fingerprint 关闭活跃
   Incident；新增维护静默窗（匹配则抑制）与声明式 Runbook 路由（先执行确定性
   Action，失败再进入 AI 分析）。
6. **SSH 主机指纹**：Linux Runner 与 Machine Router 使用 `paramiko.RejectPolicy`
   并加载 `AIOPS_SSH_KNOWN_HOSTS`（未配置时尝试系统默认 known_hosts）；主机密钥
   无法验证时失败关闭，不再使用 `AutoAddPolicy`。
7. **Watchdog**：控制面内置轻量定时巡检（可配置关闭），对心跳超期机器自动创建
   Incident、对待审批过期记录升级、对长时间停滞在 `AI_ANALYZING`/`REMEDIATING`
   的 Incident 记录告警事件。

## 后果

- `SPEC.md` 原“所有自动化执行经过 StackStorm”的边界调整为“所有自动化执行经过
  Job 派发与受控 Action Wrapper；StackStorm 作为可选兼容适配器”。
- 新增 PostgreSQL 迁移 `0008_p0_closed_loop.sql`，旧唯一约束替换为 partial
  unique index；历史数据因旧约束不存在活跃重复。
- `triage_worker` 需配置 `AIOPS_MACHINE_ID` 才能认领本机 Job；未配置时保持旧
  行为并记录告警日志。审批后的执行不再依赖 StackStorm。
- 主机侧 Worker 仍需在本机持有 Action 清单、脚本与必要权限；控制面不集中保存
  SSH 私钥。
