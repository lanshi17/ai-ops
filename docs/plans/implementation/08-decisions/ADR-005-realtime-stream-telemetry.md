---
schema_version: 1
id: ADR-005
type: ADR
name: "Realtime Dashboard event stream, job execution logs, and operational telemetry"
design_status: approved
implementation_status: in_progress
verification_status: pending
---

# ADR-005 — Dashboard 实时事件流、任务日志与效能遥测

Status: approved (repository owner explicit instruction in session, 2026-12-25; no EPE signature)
Decision owner: platform owner
Related: `SPEC-001`, `ARCH-001`, `ADR-003`, `ADR-004`, `TASK-044`

## 背景

ADR-003/ADR-004 已补齐 Job 派发、告警生命周期、运维模块与基础直方图指标，但
Dashboard 仍需手动刷新、缺少任务执行日志流，且运维效能指标（MTTD、自动自愈率、
AI 建议采纳率、LLM 成本/fallback）与 Worker 遥测输出仍不完整。

## 决策

1. **Job 日志表与 API**：新增 `job_logs`（job_id/incident_id/level/message/data/
   created_at）；Job 创建、认领、租约回收、完成、失败、取消自动写结构化日志；
   持有有效租约的 Worker 可通过 `POST /api/v1/jobs/{job_id}/logs` 追加脱敏日志；
   `GET /api/v1/jobs/{job_id}/logs` 与 `GET /api/v1/incidents/{id}/job-logs` 支持
   `after_id`/`limit` 游标查询并遵守 `machine_scope`。
2. **SSE 实时事件流**：`GET /api/v1/events/stream` 基于认证（管理员会话 Cookie 或
   Bearer）按时间游标轮询数据库，输出 `incident_event`、`job`、`job_log` SSE 事件；
   支持 `once`、`since`/`Last-Event-ID`、`lookback_seconds`、`poll_seconds`、
   `max_seconds`、`incident_id`/`machine_id` 过滤，并应用 machine_scope；不引入
   Redis/WebSocket 等额外基础设施。
3. **Dashboard 实时刷新**：登录后建立 EventSource（`lookback_seconds=0`），显示
   `#realtime-status` 连接状态，事件到达时防抖刷新当前页面；Incident 详情新增
   `#job-logs` 展示任务执行日志。
4. **运维效能与 AI/LLM 遥测**：新增告警检测延迟直方图
   `aiops_incident_detection_seconds`；关闭结果计数 `aiops_incidents_closed_total`
   （auto_recovered / automated_health_check / health_check / manual_close /
   callback_close）；AI 建议计数 `aiops_ai_suggestions_total`（accepted/rejected/
   superseded）；`DshPiSdkClient` 记录 `last_route`、`last_fallback_used`、
   `last_usage`（input/output/total tokens）；Worker 周期摘要输出 `ai_calls`、
   `ai_fallbacks`、`ai_errors`、`ai_tokens_input`、`ai_tokens_output`、
   `ai_last_route`。

## 后果

- 新增迁移 `0011_dashboard_stream.sql`；旧库需执行。
- SSE 为单进程数据库轮询实现；多实例部署下每个实例独立流，事件最终一致，不要求
  跨实例广播。轮询频率/单次事件数受 `poll_seconds` 与 `limit` 限制。
- Dashboard 日志与 SSE 事件只包含脱敏字段；不新增 LLM 账单金额，token 用量供
  外部价格配置换算成本。飞书交互式审批卡片仍待后续 ChatOps 迭代。
