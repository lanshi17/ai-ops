# CONTRACT-INCIDENT-API — Incident API 契约

Contract version: v1
Status: approved
Related: `SPEC-001`, `MOD-INCIDENT`

## 资源模型

`incidents` 保存当前状态和摘要。`incident_events` 保存不可变的阶段记录。`incident_approvals` 保存具体动作、参数摘要、决定、操作者和过期时间。外部使用统一 `incident_id`，内部数据库主键不能替代它。

## 接口

| 方法 | 路径 | 用途 | 幂等键 |
| --- | --- | --- | --- |
| POST | `/api/v1/incidents` | 创建或按 fingerprint 去重 | `source + fingerprint` |
| GET | `/api/v1/incidents` | 查询 Incident 列表 | 无 |
| GET | `/api/v1/incidents/{id}` | 查询详情和当前状态 | 无 |
| POST | `/api/v1/incidents/{id}/ack` | 确认告警 | `request_id` |
| POST | `/api/v1/incidents/{id}/approve` | 批准具体动作和参数摘要 | `approval_id` |
| POST | `/api/v1/incidents/{id}/reject` | 拒绝建议 | `approval_id` |
| POST | `/api/v1/incidents/{id}/resolve` | 记录恢复或人工关闭 | `request_id` |
| GET | `/api/v1/incidents/{id}/timeline` | 查询事件时间线 | 无 |
| GET | `/api/v1/incidents/{id}/approvals` | 查询审批记录 | 无 |

## 创建请求最小字段

```json
{
  "source": "alertmanager",
  "service": "example-service",
  "target": "host-or-workload",
  "severity": "high",
  "fingerprint": "stable-alert-fingerprint",
  "alert": {},
  "occurred_at": "2026-12-21T07:00:00Z"
}
```

服务端补充 `incident_id`、`status`、`created_at`、`updated_at` 和去重计数。客户端不能直接写入 `CLOSED`、`ESCALATED` 等受保护状态。

## 状态规则

`RECEIVED` 进入 `REMEDIATING`，确定性修复后进入 `VERIFYING`。健康检查成功进入 `CLOSED`。修复失败进入 `AI_ANALYZING`，低风险建议经过本地复核后可回到 `REMEDIATING`，中高风险进入 `AWAITING_HUMAN`。审批后创建恢复工作流，失败或超时进入 `FAILED` 或 `ESCALATED`。重复或抑制事件进入 `SUPPRESSED`。

## 错误和认证

错误统一返回 `code`、`message`、`request_id` 和可选 `details`。身份认证、审批过期、参数摘要不一致、状态冲突和重复回调必须有稳定错误码。服务端拒绝未知字段和越权状态转移，日志不得记录密钥或完整敏感载荷。

## 验证要求

- 相同 fingerprint 的并发创建只产生一个可执行 Incident。
- 已关闭 Incident 的危险动作请求被拒绝。
- 审批参数摘要不一致时不能恢复工作流。
- 重复回调返回幂等结果且不重复执行 Action。
- 每次状态变化都有时间线事件和操作者来源。

## Multi-user and multi-machine delta (draft, TASK-005)

Status: draft — owner approval pending; existing v1 endpoints remain compatible.

- Authentication: `AIOPS_API_TOKEN` remains a deployment/service admin bearer token. Database users have `admin`, `operator` or `viewer` roles. User tokens are opaque strings returned in plaintext once at creation; only the SHA-256 digest and short prefix are stored. Expired, revoked or inactive-user tokens receive `401 UNAUTHENTICATED`. Read endpoints allow any authenticated role; Incident writes/approvals require `operator` or `admin`; user/token/machine management and platform audit require `admin`.
- Actor binding: for user tokens the authenticated username is authoritative. Request fields `operator` / `approved_by` must be omitted or match that username; mismatches return `403 FORBIDDEN`. Legacy service tokens retain explicit StackStorm/callback operator labels.
- New endpoints:
  - `GET /api/v1/auth/whoami`
  - `POST/GET /api/v1/users`, `GET/PATCH /api/v1/users/{user_id}`, `GET/POST /api/v1/users/{user_id}/tokens`, `DELETE /api/v1/users/{user_id}/tokens/{token_id}`
  - `GET/POST /api/v1/machines` (`GET` filters `enabled`, `transport`, `environment`, `tag`, `limit`, `offset`; scope applies before pagination), `GET/PATCH /api/v1/machines/{machine_id}` (`PATCH` also updates `address`, `transport`, `ssh_user`, `ssh_port`, `ssh_key_env`, `manifest_path` with host/port/env validation), `POST /api/v1/machines/{machine_id}/heartbeat`, `GET/POST /api/v1/machines/{machine_id}/inventory`
  - `GET /api/v1/machines/{machine_id}/scripts` (filters `status`, `policy_category`, `q`, `limit`, `offset`; `include_details=false` omits the related unpaginated arrays), `GET /api/v1/machines/{machine_id}/actions` (`limit`, `offset`), `GET /api/v1/machines/{machine_id}/inventory/history` (`limit`, `offset`)
  - `GET /api/v1/machines/{machine_id}/inventory/{runtime-findings,secret-findings,secret-unreadable,unreadable,duplicate-groups}` (each paginated with `limit`, `offset` and `total`), plus existing `/inventory/snapshots` (`limit`, `offset`)
  - `GET /api/v1/audit/platform`
- User scope: `POST /api/v1/users` / `PATCH /api/v1/users/{id}` accept optional `machine_scope: [machine_id, ...]` (lowercase machine IDs, deduplicated, max 64); `GET /api/v1/auth/whoami` and user responses expose it. Non-admin users with a non-empty scope only list/access machines, machine `/scripts`/`/actions`/`/inventory`/heartbeat, incidents and `/audit/events` for those machine IDs; creation must resolve to an in-scope machine before insert; out-of-scope requests return `403 FORBIDDEN`; empty scope remains global; `admin` and the service token are global.
- Incident machine scope: `POST /api/v1/incidents` accepts optional `machine_id`; explicit unknown/disabled machines fail with `MACHINE_NOT_FOUND` / `MACHINE_DISABLED`. Otherwise a target matching a registered machine identifier resolves to it; unmatched legacy targets keep `machine_id: null`. `GET /api/v1/incidents` and `GET /api/v1/audit/events` accept `machine_id` filters. Recovery workflow payloads include `machine_id`.
- Machine inventory uploads accept schema version 1 inventory JSON produced by `aiops-scripts` (plus `machine_id`), reject unknown fields/invalid counts/oversized bodies, store the latest report per machine and update `last_seen_at`.
- Inventory uploads may also include optional `inventory_ok`, `runtime_ok`, and `runtime_bindings` (schema version 1 runtime audit output with `ok`, `references_count`, `classification_counts`, `uncovered_references`, `references`). The API validates these fields, keeps old direct inventory uploads compatible, and exposes runtime status/counts in `inventory_summary`.
- Inventory uploads may include optional `secret_ok` and `secret_scan` (schema version 1 masked scan: `scanned_files`, `findings_count`, `findings` with exactly `path`/`line`/`kind`/`key`/`severity`/`fingerprint`, `unreadable`, `counts_by_severity`, `counts_by_kind`, `ok`). Extra fields in findings are rejected with 422 (raw values cannot be persisted); summaries include `secret_ok`/`secret_findings_count`/`secret_unreadable_count`, `/scripts` exposes the masked scan, and unreviewed findings can sync as high `ScriptSecretFinding` Incidents with no value payloads.
- Inventory reports may carry `unreadable_policy_categories` (map of policy category to non-negative count) and unreadable entries restricted to `path`/`error`/`policy_category`/`policy_reason`; duplicate groups include `managed_paths`, `dispositioned_paths`, and `unreviewed_paths`, with `counts.unreviewed_duplicate_groups`. `/scripts` returns `unreadable`, `unreadable_policy_categories`, and `duplicate_groups` for inspection.
- Inventory reports may carry sanitized `action_catalog` (list of objects restricted to `name`/`description`/`timeout_seconds`/`retry_policy`/`idempotency_key`/`health_check`/`risk_level`/`requires_human`/`auto_execute`/`read_only`/`deduplicate`/`targets`/`category`/`source_script`/`schema`/`machine_id`/`manifest_reference`, with `machine_id` matching the inventory machine) and `action_catalog_error` (string or null). Unknown fields/invalid types are rejected with 422; `inventory_summary` exposes `action_catalog_count`. `/actions` prefers the uploaded catalog (`catalog_source: inventory_report`), falls back to local manifest resolution (`catalog_source: local_manifest`), and returns 503 `MACHINE_MANIFEST_UNAVAILABLE` only when neither is available; it never returns argv/script contents/absolute script paths/secrets.
- Script-audit sync callers create standard Incidents (`POST /api/v1/incidents`) with `source=script-audit`, `service=script-management`, `target = machine_id`, and stable fingerprint `script-audit-<sha256(issue_key)[:32]>`. Runtime uncovered references and `runtime_drift` policy findings are `medium`; manifest drift/missing/unreadable and `security_blocked` findings are `high`; repeated sync relies on existing source+fingerprint deduplication instead of creating duplicates. Alert metadata is non-secret audit context (kind/category/path/unit/reason), and remediation still requires the normal approval path.
- Machine catalog endpoints are read-only for any authenticated role: `/scripts` returns filtered/paginated rows from the latest inventory report plus counts, policy categories, manifest status and runtime bindings (404 when no inventory exists); `/actions` returns paginated manifest Action metadata (`name`, risk/approval/read-only/idempotency/timeout/schema/source reference) resolved from the machine `manifest_path` or machine registry without executing handlers or returning script contents/secrets (503 `MACHINE_MANIFEST_UNAVAILABLE` when missing/invalid). The paginated inventory collection endpoints return `items`, `total`, `limit`, `offset` plus runtime/secret summary metadata (without unpaginated detail arrays) and enforce the same machine scope/404 behavior; `GET /api/v1/users` and `GET /api/v1/audit/platform` also accept `limit`/`offset`.
- Inventory history: each successful inventory upload writes a `machine_inventory_reported` platform audit event for the machine with only redacted aggregate details (`ok`, `inventory_ok`, `counts`, `policy_categories`, `unreadable_policy_categories`, `unreadable_count`, `runtime_ok`, `runtime_uncovered_count`, `masked_scan_ok`, `masked_findings_count`, `masked_unreadable_count`, `action_catalog_count`, `duplicate_groups`, `unreviewed_duplicate_groups`, `inventory_changes`, `snapshot_id`, `generated_at`); no script paths/findings/argv/secrets. `GET /api/v1/machines/{machine_id}/inventory/history` returns newest-first `items`/`events`, `total`, `limit` (1–100), `offset`; unknown machine 404; machine-scope 403 enforced; older events missing new fields remain readable.
- Inventory snapshots/diff: every successful upload stores a retained snapshot (newest 20 per machine) and adds `snapshot_id` and `inventory_changes` to the upload response; the audit event adds only the aggregate `inventory_changes` summary. `GET /api/v1/machines/{id}/inventory/snapshots?limit=&offset=` returns newest-first sanitized snapshot summaries plus `total`/`limit`/`offset`; `GET /api/v1/machines/{id}/inventory/snapshots/{snapshot_id}` returns the snapshot summary and stored `inventory` report; `GET /api/v1/machines/{id}/inventory/diff?from_snapshot_id=&to_snapshot_id=` compares two snapshots of the same machine (default newest vs previous) and returns changed scripts (added/removed/status plus `scripts_metadata_changed` for policy category/reason/sha256/duplicate_count/executable), manifest (`status`/`expected_sha256`/`actual_sha256`/`reference`/`source`/`category`/`path`), action catalog (added/removed plus `action_catalog_changed` with `name`/`changed_fields` only), counts and runtime/masked-scan detail with `available:false` when no previous snapshot exists; unknown machine/snapshot 404, invalid pagination/IDs 422, machine_scope 403 enforced. Audit history stores only counts (`scripts_metadata_changed`, `action_catalog_changed` included in summary), not paths/field values/schemas.
- Inventory policy classification precedence: managed manifest entries first; any explicit reviewed policy disposition second (overrides duplicate, including `security_blocked`/`duplicate_copy`/`out_of_scope` and other categories); duplicate grouping third (fallback for unreviewed copies); otherwise unmanaged.
- dsh-pi permissions: incidents expose `dsh_pi_permission_mode` (`read-only`/`workspace-write`/`danger-full-access`, default `workspace-write`) and accept authenticated operator `PATCH /api/v1/incidents/{incident_id}/dsh-pi/permission-mode`. Runtime permission checks surface through `GET/POST /api/v1/incidents/{incident_id}/dsh-pi/permission-requests` (paginated `limit`/`offset`, idempotent `request_id`) and `GET .../permission-requests/{request_id}`; `POST .../permission-requests/{request_id}/decision` accepts `approved`/`rejected`/`cancelled` once, enforces expiry, binds the authenticated operator, updates the request and writes a timeline event. Requests and decisions are incident-scoped, and terminal incidents reject new permission approvals.
- Platform administration mutations write redacted `platform_audit_events`; plaintext tokens are never stored there.
