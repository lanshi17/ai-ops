# Operations guide — Unified AIOps Platform

Scope: local development, first-phase deployment and drill procedures for the
platform code in this repository. `SPEC-001`, the implementation architecture
docs and ADR-001 are marked `approved` by repository owner instruction
(2026-12-21). The multi-user/multi-machine expansion (`ADR-002`, `TASK-005`) is
draft pending owner approval; procedures that touch production hosts, containers, firewalls,
certificates or secret stores still require explicit authorization under
`AGENTS.md`.

## Components and boundaries

| Unit | Path / dependency | Responsibility |
| --- | --- | --- |
| Incident API | `src/aiops/interfaces/http/api.py`, `src/aiops/application/services/service.py` | Incident state, dedup, timeline, approvals, audit, callbacks |
| Identity and machines | `src/aiops/application/identity.py`, `src/aiops/application/machines.py`, `src/aiops/infrastructure/machine_config.py` | Users/tokens/RBAC, machine registry, heartbeats, inventory reports, platform audit |
| Action Wrapper | `src/aiops/infrastructure/execution/action_wrapper/` | Contract JSON, registry, idempotency, existing script wrappers |
| Execution runners | `src/aiops/infrastructure/execution/runners/` | Allowlisted Linux/Local/SSH, Docker, Kubernetes operations |
| AI diagnosis adapters | `src/aiops/infrastructure/integrations/ai/` | Redacted context, OpenResponses or local dsh-pi subprocess, schema and local risk policy |
| Approval integration | `src/aiops/infrastructure/integrations/approvals/` | notification-hub payload, callback normalization |
| StackStorm packs | `stackstorm/packs/aiops`, `stackstorm/packs/ops_ai` | Rules, actions and Orquesta workflows |
| Dashboard | `dashboard/`, served at `/dashboard/` | Multi-page static app: login, data overview, incidents list/detail, machines list/detail, users, audit; clean detail routes |
| Platform jobs/watchdog | `src/aiops/application/jobs.py`, `src/aiops/application/watchdog.py`, `src/aiops/application/runbook.py`, `src/aiops/application/maintenance.py` | Lease-based Job dispatch/claim, deterministic Runbook routing, maintenance windows, offline/approval/stalled watchdog |
| Lifecycle modules | `src/aiops/application/automation.py`, `src/aiops/application/catalog.py`, `src/aiops/application/changes.py`, `src/aiops/application/knowledge.py`, `src/aiops/application/secrets.py`, `src/aiops/infrastructure/integrations/ai/context_collector.py` | Cron schedules + canary batch rollouts, asset/service catalog & drift, change tracking + rollback metadata, postmortems/KB, secret-reference metadata + break-glass audit, read-only diagnostic context collector |
| Realtime/telemetry | `src/aiops/application/stream.py`, `src/aiops/application/jobs.py`, Dashboard SSE | SSE event stream (`incident_event`/`job`/`job_log`), Job execution log API, detection/close/AI-suggestion histograms and token/fallback telemetry |
| PostgreSQL migration | `migrations/postgres/0001_initial.sql` … `0014_network_security.sql` | Incident/event/approval/idempotency/callback, users/tokens/sessions, machines/inventory/platform-audit, admin sessions, triage guidance, jobs/maintenance/active dedup/reminders, schedules/rollouts/changes, knowledge/secrets/break-glass, job logs, transactional outbox events, dsh-pi permissions, network security events/block rules |
| Compose / Railway | `deploy/docker-compose.yml`, `railway.json`, `deploy/entrypoint.sh` | Incident API + PostgreSQL control plane; `home`/`lanshi-dev`/`lab` push reports/heartbeats; runners remain separate |

The notification-hub service is an external deployment unit; integrate through its
`/notify` and signed callback HTTP API. Its code is not part of this repository.
The Railway `notification-hub` deployment in this workspace (MagicPush generic
gateway) accepts only `title/content/level/channel/tags/metadata/type`; set
`AIOPS_NOTIFICATION_ACTIONS_ENABLED=false` so the adapter omits
`actions`/`action_ttl_seconds`/`callback_url`, and users open the Dashboard
link in the message to act. The callback endpoint and action binding remain
available for notification-hub deployments that implement one-time action
links.

## Configuration (names only)

Inject values from the deployment secret manager. Never commit real values or
read `linxi-chat-secrets.env` / `notification-callback-secret.txt` into logs or
evidence.

| Variable | Consumer | Notes |
| --- | --- | --- |
| `AIOPS_DATABASE_URL` | Incident API, migration | `postgresql+psycopg://...` in deployment; SQLite allowed for local tests |
| `AIOPS_API_TOKEN` | Incident API / StackStorm actions / host triage Worker | Independent service bearer token; the Worker must use this service token (not a user token) so `POST /api/v1/incidents/{id}/feishu-thread` succeeds |
| `AIOPS_ADMIN_USERNAME` | Incident API / Dashboard | Administrator login username; must be set with `AIOPS_ADMIN_PASSWORD_HASH` |
| `AIOPS_ADMIN_PASSWORD_HASH` | Incident API / Dashboard | Scrypt password hash generated by `python -m aiops.infrastructure.passwords hash`; never store plaintext |
| `AIOPS_ADMIN_DISPLAY_NAME` | Incident API / Dashboard | Optional administrator display name; default `Administrator` |
| `AIOPS_SESSION_TTL_SECONDS` | Incident API / Dashboard | Admin session lifetime in seconds; default 28800, minimum 60 |
| `AIOPS_MACHINE_REGISTRY` | Incident API / Action Wrapper | Optional machine routing YAML; API syncs metadata on startup, Wrapper resolves target → machine manifest/transport; template [machines.example.yaml](../deploy/machines.example.yaml) |
| `AIOPS_MACHINE_OFFLINE_SECONDS` | Incident API | Heartbeat freshness threshold for `online`/`offline` status; default 300 |
| `AIOPS_MACHINE_ID` | Script inventory CLI | Optional default machine identifier written into inventory reports |
| `AIOPS_INCIDENT_API_URL` | Machine report CLI | Optional default Incident API base URL for explicit `--upload`; default localhost:8080 |
| `AIOPS_API_TOKEN` | Machine report CLI / API clients | Bearer token read from env name (never passed on CLI/logged); report upload uses it when `--upload` |
| `AIOPS_WEBHOOK_TOKEN` | Webhook receivers | Falls back to `AIOPS_API_TOKEN` if unset |
| `AIOPS_CALLBACK_SECRET` | Callback verification | Must match notification-hub `CALLBACK_SIGNING_SECRET` (or its fallback token) |
| `AIOPS_CALLBACK_TOLERANCE_SECONDS` | Callback verification | Default 300 seconds |
| `AIOPS_ALLOWED_TARGETS` | Action Wrapper | Comma-separated global target allowlist |
| `AIOPS_LINUX_ALLOWED_HOSTS` | Linux runner | Allowlisted local/SSH hosts |
| `AIOPS_DOCKER_ALLOWED_CONTAINERS` | Docker runner | Exact names or glob patterns; empty denies all |
| `AIOPS_K8S_ALLOWED_NAMESPACES` | Kubernetes runner | Exact namespace allowlist; empty denies all |
| `AIOPS_ACTION_STATE_DB` | Action Wrapper idempotency | Durable SQLite path; keep on persistent volume |
| `AIOPS_PROD_SCRIPTS_ENABLED` | Script wrapper actions | Set `false` to disable script action execution |
| `AIOPS_REPOSITORY_ROOT` | Action Wrapper | 部署根目录，默认本仓库根目录；脚本目录由部署环境提供，不入库 |
| `AIOPS_SCRIPT_MANIFEST` | Action Wrapper / script inventory | Optional machine-local YAML manifest mapping existing scripts to Actions; keep host paths in an untracked file such as `data/scripts-manifest.yaml`; template: [scripts.manifest.example.yaml](../deploy/scripts.manifest.example.yaml) |
| `AIOPS_SCRIPT_ROOTS` | Script inventory CLI | Comma-separated scan roots when `--root` is not supplied; overrides manifest top-level `roots`, which is used when both are absent |
| `AIOPS_SCRIPT_INVENTORY_POLICY` | Script inventory CLI | Optional YAML exclusion policy (`--policy` overrides it); matched non-managed scripts are reported as `ignored` with category/reason instead of `unmanaged` |
| `AIOPS_HOST_CATALOG` | Script inventory CLI / machine report / agent / Action Registry | Optional unified host catalog YAML (`--catalog`) with `roots`, registered `actions`, and `ignored` rules; supersedes separate manifest/policy for supported consumers while the legacy pair remains supported |
| `AIOPS_SCRIPT_INVENTORY_PATH` | Runtime binding audit CLI | Policy-resolved inventory JSON consumed by `aiops-runtime-audit` when `--inventory` is omitted |
| `AIOPS_STACKSTORM_RECOVERY_WEBHOOK_URL` | Approval recovery trigger | StackStorm `aiops/approval-recovery` webhook |
| `AIOPS_NOTIFICATION_HUB_URL` / `AIOPS_NOTIFICATION_HUB_TOKEN` | Notification actions | Existing notification-hub `/notify` API |
| `AIOPS_NOTIFICATION_CHANNEL` / `AIOPS_DASHBOARD_URL` | Notification template | Channel and handling link |
| `AIOPS_NOTIFICATION_ACTIONS_ENABLED` | Notification adapter | Default `true` for rich action/callback hubs; set `false` for the Railway notification-hub generic `/notify` contract (Dashboard link handles approval) |
| `AIOPS_FEISHU_EVENT_VERIFICATION_TOKEN` | Feishu bot event webhook | Required Verification Token from Feishu event subscription; verified for challenge and every event |
| `AIOPS_FEISHU_EVENT_ENCRYPT_KEY` | Feishu bot event webhook | Optional Encrypt Key; enables signature verification and AES-256-CBC decryption of `{"encrypt": ...}` pushes |
| `AIOPS_FEISHU_APP_ID` / `AIOPS_FEISHU_APP_SECRET` | Feishu bot event webhook | Self-built app credentials used to reply in the message thread; never commit values |
| `AIOPS_FEISHU_API_BASE_URL` | Feishu bot event webhook | Default `https://open.feishu.cn`; override only for tests/proxies |
| `AIOPS_FEISHU_ALLOWED_CHAT_IDS` / `AIOPS_FEISHU_ALLOWED_OPEN_IDS` | Feishu bot event webhook | Comma-separated allowlists; at least one must be set, otherwise events are ignored; both are enforced when both are present |
| `AIOPS_FEISHU_BOT_OPEN_ID` | Feishu bot event webhook | Optional bot open_id; when set, mentions must target this bot |
| `AIOPS_FEISHU_DEFAULT_TARGET` / `AIOPS_FEISHU_DEFAULT_SERVICE` / `AIOPS_FEISHU_DEFAULT_SEVERITY` | Feishu bot event webhook | Incident defaults for @bot requests (default `lanshi-dev` / `feishu-ops` / `medium`) |
| `AIOPS_FEISHU_APPROVAL_CARDS_ENABLED` / `AIOPS_FEISHU_APPROVAL_CHAT_ID` | Host auto-triage worker / Feishu bot | Optional interactive approval cards (default off, enabled on the Worker); the parent API must set the same `AIOPS_FEISHU_APPROVAL_CHAT_ID` and include it in `AIOPS_FEISHU_ALLOWED_CHAT_IDS` so card thread binding succeeds; card action callbacks reuse `POST /api/v1/feishu/events` with token/signature/allowlist checks and bound approve/reject values |
| `AIOPS_AI_PROVIDER` | Incident API diagnosis event metadata | `openclaw` (default) or `dsh-pi` |
| `AIOPS_DSH_PI_BIN` / `AIOPS_DSH_PI_HOME` | Local dsh-pi AI agent | Binary path (default `dsh-pi`) and optional `HOME` for the dsh-pi profile/credentials service; never stores API keys |
| `AIOPS_DSH_PI_TIMEOUT_SECONDS` / `AIOPS_DSH_PI_MAX_OUTPUT_BYTES` | Local dsh-pi AI agent | Bounded subprocess timeout (default 120s) and output size (65536) |
| `AIOPS_DSH_PI_BACKEND` | Host auto-triage worker | `sdk` (DeepSeek Harness Python SDK) or `cli` fallback; default `cli` |
| `AIOPS_DSH_PI_DSH_BIN` / `AIOPS_DSH_PI_PROFILE` | SDK auto-triage worker | Path to a dsh-pi build exposing `dsh-pi sdk` / `--profile sdk`; profile defaults to `sdk` |
| `AIOPS_DSH_PI_PERMISSION_MODE` | SDK auto-triage worker | Fallback dsh-pi permission mode when an Incident has no explicit mode: `read-only`, `workspace-write` (default) or `danger-full-access`; Dashboard can switch it per Incident |
| `AIOPS_DSH_PI_PERMISSION_TIMEOUT_SECONDS` / `AIOPS_DSH_PI_PERMISSION_POLL_SECONDS` | SDK auto-triage worker | Wait/poll bounds for Dashboard approval of dsh-pi `approval/request` permissions (defaults 300s / 1s) |
| `AIOPS_DSH_PI_DSH_HOME` | SDK auto-triage worker | Explicit writable home required by the Python SDK handshake; dsh-pi still owns its private data directory for sessions/credentials |
| `AIOPS_DSH_PI_PROVIDER` / `AIOPS_DSH_PI_MODEL` | SDK auto-triage worker | Provider/model route, e.g. `opencode-go` / `deepseek-v4.1-flash` matching the configured dsh-pi profile |
| `AIOPS_DSH_PI_FALLBACK_MODELS` | SDK auto-triage worker | Optional comma-separated `provider:model` fallback routes tried in order on model exhaustion/upstream error/timeout; each output still passes local schema, policy and approval |
| `AIOPS_DSH_PI_PATCHES` | SDK auto-triage worker | Optional comma-separated caller patch overlays forwarded to the SDK launch |
| `AIOPS_DSH_PI_REASONING_EFFORT` / `AIOPS_DSH_PI_MAX_TOKENS` | SDK auto-triage worker | Optional SDK route/output controls |
| `AIOPS_TRIAGE_API_URL` | Host auto-triage worker | Incident API base URL (falls back to `AIOPS_API_URL` / `AIOPS_INCIDENT_API_URL`) |
| `AIOPS_TRIAGE_POLL_INTERVAL_SECONDS` / `AIOPS_TRIAGE_MAX_AGE_SECONDS` | Host auto-triage worker | Poll interval (default 15s, min 0.5s) and max age for automatic pickup (default 3600s, min 60s) |
| `AIOPS_TRIAGE_STATE_DB` | Host auto-triage worker | Local SQLite state for idempotent stages and notification retries (default: `triage_state.db` under the repository `data/` directory) |
| `AIOPS_TRIAGE_QUOTA_RETRY_MAX_ATTEMPTS` / `AIOPS_TRIAGE_QUOTA_RETRY_BASE_SECONDS` / `AIOPS_TRIAGE_QUOTA_RETRY_MAX_SECONDS` | Host auto-triage worker | Bounded exponential backoff for model quota/rate-limit failures before escalating to human (defaults: 4 consecutive failed attempts, 300s base delay, 1800s cap) |
| `AIOPS_TRIAGE_NOTIFICATION_CHANNEL` | Host auto-triage worker | Escalation/approval channel, e.g. `feishu`; falls back to `AIOPS_NOTIFICATION_CHANNEL` |
| `AIOPS_TRIAGE_EXECUTE_ACTIONS` | Host auto-triage worker | Allow policy-approved low-risk remediation through the Action Wrapper; default `true` |
| `AIOPS_TRIAGE_MACHINE_ID` | Host auto-triage worker | Machine this worker claims Jobs for (falls back to `AIOPS_MACHINE_ID`); approval/runbook/AI remediation Jobs are only pulled when set |
| `AIOPS_JOB_LEASE_SECONDS` / `AIOPS_JOB_MAX_ATTEMPTS` | Incident API / Worker | Job lease default 300s (min 10) and max attempts default 3; expired leases are reclaimed and re-queued until max attempts then `EXPIRED` |
| `AIOPS_RUNBOOK_RULES_PATH` | Incident API | Optional YAML/JSON declarative Runbook rules; only registered, low-risk `auto_execute` non-readonly actions are dispatched deterministically and failure falls back to AI analysis |
| `AIOPS_SSH_KNOWN_HOSTS` | Linux runner / Machine Router | Strict known_hosts path; `RejectPolicy` is always used and unverified host keys fail closed (no `AutoAddPolicy`) |
| `AIOPS_WATCHDOG_ENABLED` / `AIOPS_WATCHDOG_INTERVAL_SECONDS` | Incident API | Lightweight background watchdog (default off, interval 60s); also available via `POST /api/v1/watchdog/run` |
| `AIOPS_WATCHDOG_STALE_AI_SECONDS` / `AIOPS_WATCHDOG_STALE_REMEDIATING_SECONDS` | Incident API | Stalled-incident event thresholds (default 900s each) |
| `AIOPS_APPROVAL_EXPIRY_REMINDER_SECONDS` | Incident API / Watchdog | Reminder event window before approval expiry (default 300s) |
| `AIOPS_DIAGNOSTIC_CONTEXT_ENABLED` / `AIOPS_DIAGNOSTIC_CONTEXT_TIMEOUT_SECONDS` / `AIOPS_DIAGNOSTIC_CONTEXT_MAX_OUTPUT_BYTES` / `AIOPS_DIAGNOSTIC_CONTEXT_MAX_ITEMS` | Host auto-triage worker | Optional fixed-argv read-only diagnostic context collection before AI (default disabled, timeout 8s, 4096 bytes, 8 items); best-effort and redacted |
| `AIOPS_SCHEDULER_ENABLED` / `AIOPS_SCHEDULER_INTERVAL_SECONDS` | Incident API | Background Cron scheduler + rollout advancer (default off, interval 60s); also `POST /api/v1/schedules/run-due` and `/rollouts/{id}/advance` |
| `AIOPS_OPENCLAW_BASE_URL` / `AIOPS_OPENCLAW_API_KEY` | OpenClaw adapter | Separate `ops-agent` credentials; never model-controlled |
| `AIOPS_OPENCLAW_AGENT_ID` / `AIOPS_OPENCLAW_RESPONSES_PATH` | OpenClaw adapter | Default `ops-agent` and `/v1/responses`; verify against deployed version |
| `AIOPS_OPENCLAW_TIMEOUT_SECONDS` / `AIOPS_OPENCLAW_MAX_RESPONSE_BYTES` | OpenClaw adapter | Bounded call and response |
| `AIOPS_SSH_USER` / `AIOPS_SSH_KEY_PATH` | Linux SSH runner / remote script fallback | Secret reference names only, not values; per-machine registry can set `ssh_user`, `ssh_port` and `ssh_key_env` (env var name) |
| `AIOPS_MONITOR_INTERVAL_SECONDS` / `AIOPS_MONITOR_ATTACK_INTERVAL_SECONDS` | SSH monitoring collector | Resource poll interval (default 60s) and attack-log aggregation interval (default 300s) |
| `AIOPS_MONITOR_ATTACK_WINDOW_DAYS` | SSH monitoring collector | Daily attack aggregation window (default 7, max 14) |
| `AIOPS_MONITOR_SSH_TIMEOUT_SECONDS` | SSH monitoring collector | Local/SSH fixed-script timeout (default 15s) |
| `AIOPS_MONITOR_KNOWN_HOSTS` | SSH monitoring collector | Optional explicit known_hosts path; `StrictHostKeyChecking=yes` is always used |

## Lifecycle operations and governance APIs

- Asset/service catalog: `GET /api/v1/catalog/assets`, `GET /api/v1/catalog/services`,
  `GET /api/v1/catalog/machines/{machine_id}/drift` (based on uploaded inventory
  report fields `services`, `listening_ports`, `containers`, `certificates`,
  `dependencies`/aliases and snapshots).
- Schedules/rollouts: `POST/GET/DELETE /api/v1/schedules`,
  `POST /api/v1/schedules/run-due`, `POST/GET /api/v1/rollouts`,
  `POST /api/v1/rollouts/{id}/advance|cancel`. Scheduled/rollout actions must be
  registered low-risk `auto_execute` Actions; rollouts run a canary batch then
  advance on health-check-passed Jobs and automatically stop on failure.
- Changes/rollback: `POST/GET /api/v1/changes`,
  `GET /api/v1/incidents/{id}/changes?window_minutes=30`. High/critical write
  Actions (custom definitions and manifest entries) must declare `rollback_action`
  (optional `pre_check_action`/`post_check_action`).
- Knowledge/postmortems: `POST/GET /api/v1/knowledge`,
  `POST /api/v1/knowledge/{id}/approve` (admin), and
  `POST /api/v1/incidents/{id}/postmortem` for CLOSED incidents; only approved
  entries are injected into auto-triage AI context.
- Secrets/break-glass: `POST/GET/DELETE /api/v1/secrets/references` (admin metadata
  only, never stores values) and `POST/GET /api/v1/break-glass` plus
  `approve/use/revoke` (different-admin approval, expiry enforced, audit events).
- Realtime/job logs: `GET/POST /api/v1/jobs/{job_id}/logs`,
  `GET /api/v1/incidents/{incident_id}/job-logs`, and authenticated SSE
  `GET /api/v1/events/stream` (`once`, `since`/`Last-Event-ID`, `lookback_seconds`,
  `max_seconds`, `incident_id`, `machine_id`). Dashboard connects after login and
  displays task execution logs on Incident detail.
- Feishu approval cards: with `AIOPS_FEISHU_APPROVAL_CARDS_ENABLED=true`, the
  auto-triage worker sends interactive cards instead of generic notification-hub
  approval text. Card `card.action.trigger` callbacks (and legacy callback payloads)
  are verified through the existing `/api/v1/feishu/events` endpoint, restricted by
  chat/sender allowlists, and mapped to `approve_incident` / `reject_incident` with
  the same approval binding and expiry checks.

## Network security prevention and monitoring

- Network attack events: `POST /api/v1/webhooks/network-security` (Webhook
  token via `X-AIOPS-Webhook-Token`/`X-Webhook-Token`/Bearer; same
  `AIOPS_WEBHOOK_TOKEN` as other webhooks) accepts
  `{"schema_version":1,"sensor":"firewall","events":[...]}` with up to 100
  events and bounded payload size. Authenticated operators can post the same
  event object to `POST /api/v1/network-security/events`. Inputs are validated
  (sensor/type/severity/IP/port/protocol/action/machine), `details` are redacted,
  and stable fingerprints deduplicate repeated deliveries while incrementing
  `occurrences`. Critical/high new events create and link an Incident with
  `source=network-security` unless `create_incident` is false; duplicate
  deliveries never create another Incident.
- Event triage: `GET /api/v1/network-security/events` (filters `severity`,
  `status`, `sensor`, `source`, `machine_id`, `from`, `to`, pagination),
  `GET /api/v1/network-security/events/{event_id}`, and
  `POST /api/v1/network-security/events/{event_id}/status` with
  `{"status":"acknowledged|mitigated|closed|false_positive","note":"..."}`.
  All reads/writes respect `machine_scope`; status changes and block-list
  actions write `platform_audit_events` (`network_security_event_*`,
  `network_block_rule_*`).
- Exposure and prevention findings: inventory reports may include
  `firewall_rules` (or `network_firewall_rules`) alongside the existing
  `listening_ports`, `services`, `certificates` and `dependencies`. Use
  `GET /api/v1/network-security/exposure`, `/exposure/{machine_id}`,
  `/findings` (`machine_id`, `severity`, `kind`, pagination) and
  `/machines/{machine_id}/drift` to inspect network exposure and snapshot drift
  for listening ports, services, certificates and firewall rules. Findings
  highlight non-loopback listeners on high-risk ports, expired certificates or
  certificates expiring within 30 days, and any-source firewall allow rules for
  high-risk or all ports. They are advisory, redacted and never execute changes.
- Controlled block list: `POST /api/v1/network-security/blocklist` (operator)
  proposes an IPv4/IPv6 address or CIDR (`/8` IPv4 or `/16` IPv6 minimum
  prefix), `POST /blocklist/{rule_id}/approve|revoke` (admin only) transitions
  it, and `GET /api/v1/network-security/blocklist` returns `effective_status`
  including `expired`. The API returns `enforcement=requires_registered_action_job`;
  the platform only records the approved list and never modifies host firewalls
  directly. Actual blocking must use a registered Action and Job (with existing
  risk/approval checks) after owner authorization.
- Overview/dashboard: `GET /api/v1/network-security/overview` aggregates
  events, block-list and exposure finding counts in scope, and
  `/dashboard/network-security/` provides the network security page (manual
  event entry, event triage actions, block-list propose/approve/revoke,
  findings filters, exposure list with drift/detail views). It requires the
  existing admin session login and does not accept or store an API token in the
  page.

## Hardware resource and daily network attack monitoring

- The read-only collector `aiops-ssh-monitor` (or
  `python -m aiops.workers.monitoring_collector`) reads
  `AIOPS_MACHINE_REGISTRY`, uses local fixed commands for `local` machines and
  the system OpenSSH client for `ssh` machines (`BatchMode=yes`,
  `StrictHostKeyChecking=yes`, optional `AIOPS_MONITOR_KNOWN_HOSTS` /
  `AIOPS_SSH_KNOWN_HOSTS`, optional `ssh_key_env` or
  `AIOPS_SSH_KEY_PATH`). It never accepts a user command, never modifies a host
  or firewall, and redacts output/errors; run `--once` for a one-shot cycle or
  use the same image's `monitor` role for the collector.

  ```bash
  AIOPS_API_TOKEN=... AIOPS_MACHINE_REGISTRY=data/machines.yaml \
  AIOPS_INCIDENT_API_URL=https://aiops-api-production.up.railway.app \
  .venv/bin/aiops-ssh-monitor --once
  ```

- Hardware resources are posted to
  `POST /api/v1/machines/{machine_id}/resources` (operator; whitelisted schema,
  idempotent by `machine_id + collected_at`, platform audit) and read through
  `GET /api/v1/machines/{machine_id}/resources` (latest, history and network
  bytes/sec computed from the previous snapshot). The snapshot covers CPU
  usage/load/cores, memory/swap, root disk, optional `nvidia-smi` GPU
  devices, non-loopback network interfaces, hostname/kernel and uptime.
  `GET /api/v1/dashboard/machines/summary` adds a `resources` section with
  per-machine latest values and averages/maxima.
- Daily network attack statistics are collected read-only from recent UFW
  `BLOCK`/`DROP`/`REJECT` lines and sshd rejected/failed-login lines (private
  and loopback sources excluded), aggregated per UTC day and posted to
  `POST /api/v1/machines/{machine_id}/network-attacks`. The service upserts
  `network_attack_daily_stats`, aggregates bounded top-source sample events
  (status `mitigated`, `occurrences` keeps the maximum, no Incident is created)
  and exposes `GET /api/v1/machines/{machine_id}/network-attacks`,
  `GET /api/v1/network-security/attacks` and the `attacks` field of
  `GET /api/v1/network-security/overview`
  with today, 7-day trend, top sources/types and `machine_scope` filtering.
  Log permission failures or rotation can undercount a day; use
  `sudo -n`-readable logs or `adm`/`syslog` group membership.

## Local development and tests

```bash
uv venv .venv
uv pip install --python .venv/bin/python -e '.[dev]'
.venv/bin/pytest
```

Run the API locally with a temporary token and SQLite database:

```bash
AIOPS_DATABASE_URL=sqlite:///./data/aiops.db \
AIOPS_API_TOKEN=local-dev-token \
AIOPS_ADMIN_USERNAME=admin \
AIOPS_ADMIN_PASSWORD_HASH='replace-with-scrypt-password-hash' \
AIOPS_CALLBACK_SECRET=local-test-callback-secret \
.venv/bin/uvicorn aiops.interfaces.http.main:app --host 127.0.0.1 --port 8080
```

Generate `AIOPS_ADMIN_PASSWORD_HASH` interactively with
`.venv/bin/python -m aiops.infrastructure.passwords hash` (or `aiops-admin-password hash`);
keep the hash in the deployment secret manager. Open
`http://127.0.0.1:8080/dashboard/` and log in with that administrator username
and password. The browser receives only an `HttpOnly`/`SameSite=Lax` session
cookie; it does not store an API token. API docs are at `/docs`; health is
`/health`; Prometheus text metrics are at `/metrics`.

Dashboard routes are intentionally split per view:

| Route | View |
| --- | --- |
| `/dashboard/` | Administrator password login; authenticated visitors go to incidents |
| `/dashboard/overview/` | Data overview: operations health, performance/resources, machine and AI Agent usage |
| `/dashboard/incidents/` | Incident module entry: KPIs, status/severity charts, 7-day trend and top services |
| `/dashboard/incidents/list/` | Incident list and filters |
| `/dashboard/incidents/{incident_id}` | Incident alert/log payload, timeline, approvals, AI/resolution and handling forms |
| `/dashboard/machines/` | Machine module entry: KPIs, status/environment/health charts |
| `/dashboard/machines/list/` | Paginated machine list and registration |
| `/dashboard/machines/{machine_id}` | Machine overview summary |
| `/dashboard/machines/{machine_id}/scripts` | Paginated script inventory and filters |
| `/dashboard/machines/{machine_id}/runtime` | Paginated runtime uncovered references |
| `/dashboard/machines/{machine_id}/secrets` | Paginated masked secret findings and scan-unreadable files |
| `/dashboard/machines/{machine_id}/notes` | Paginated unreadable files and duplicate groups |
| `/dashboard/machines/{machine_id}/history` | Paginated inventory history and snapshot diff |
| `/dashboard/machines/{machine_id}/resources` | Hardware resource snapshot, GPU/network details and history |
| `/dashboard/machines/{machine_id}/actions` | Paginated registered Actions |
| `/dashboard/network-security/` | Network security module entry: KPIs and event/finding/block-list charts |
| `/dashboard/network-security/events/` | Network attack monitoring event entry, filters and status actions |
| `/dashboard/network-security/events/` (daily stats section) | Daily UFW/sshd attack attempts, blocked counts and top sources |
| `/dashboard/network-security/blocklist/` | Controlled prevention block-list proposal, approval and revocation |
| `/dashboard/network-security/exposure/` | Exposure findings, machine exposure, drift and detail views |
| `/dashboard/users/` | Admin-only user module entry: KPIs, role/status/credential charts |
| `/dashboard/users/manage/` | Admin-only user management and platform audit |
| `/dashboard/audit/` | Audit module entry: KPIs, stage/type/operator charts and 7-day trend |
| `/dashboard/audit/events/` | Audit event query |

Notification links use `/dashboard/incidents/{incident_id}`. Legacy
`/dashboard/#incident/{incident_id}` links redirect through the login page to
the same detail route after authentication.

Dashboard list queries (machines, machine scripts/findings/history/actions,
incidents, users, platform audit and audit events) all send explicit
`limit`/`offset` parameters to their API and render pagination controls; the
machine detail page splits each collection into its own routed section so no
single page loads or renders every inventory collection at once.

Module entry pages (`/dashboard/incidents/`, `/dashboard/machines/`,
`/dashboard/network-security/`, `/dashboard/users/`, `/dashboard/audit/`) only
show key statistical KPI cards, visual distribution/trend charts and links to
their detail subpaths; tables, filters, registration/creation forms and
disposition actions live in the subpaths listed in the route table above.
Entry statistics use `GET /api/v1/dashboard/incidents/summary`,
`/machines/summary`, `/users/summary` (admin only), `/audit/summary`
(all respecting the caller's `machine_scope` apart from the global user
summary) and the existing `/api/v1/network-security/overview` endpoint, whose
event section adds 7-day trend, top source IP and top event type fields.

The data overview page reads `GET /api/v1/dashboard/overview` (authenticated,
respecting the caller's `machine_scope`). It aggregates persisted incident
status/trends, pending/expired approvals, machine heartbeat/inventory/runtime
and secret-scan findings, job status/source counts, recorded AI diagnosis
events (provider/agent, action, risk, approval outcomes), and P95 latency for
AI diagnosis, job execution, approval wait, alert detection, job queue wait and
incident close. The resource cards report the API process RSS, accumulated CPU
time, uptime and database `SELECT 1` health; they do not report host CPU/disk
metrics. The Dashboard shell refreshes the page on SSE events and the page has
an explicit refresh button.

Optional Dashboard browser E2E coverage starts its own temporary API/SQLite
database with a configured administrator hash, seeds a synthetic machine report
and Incident, then drives headless Chromium through password login/logout,
multi-page navigation, machine detail (scripts/runtime/masked secrets/notes/
actions), script filtering, Incident detail logs and handling forms,
acknowledge, manual close, legacy `#incident/{id}` redirect, admin users and
audit query (including API-side CLOSED/operator/note/timeline assertions). It
automatically skips when Playwright/Chromium is unavailable:

```bash
uv pip install --python .venv/bin/python -e '.[browser]'
.venv/bin/python -m playwright install chromium
.venv/bin/pytest -q tests/test_dashboard_browser.py
```

If Chromium is installed in a non-default cache, set
`PLAYWRIGHT_BROWSERS_PATH` and a writable `TMPDIR`. The test writes screenshots
under gitignored `data/` and never touches the real local Incident database or
host scripts.

## Multi-user and multi-machine management

`AIOPS_API_TOKEN` is the deployment/StackStorm service token and maps to a
`service` admin principal. Create per-user accounts and Tokens through the
admin API; per-user Tokens are shown once at creation and only their SHA-256
digest is kept in the database:

```bash
# Confirm the current principal (service token or user token).
curl -fsS -H "Authorization: Bearer $AIOPS_API_TOKEN" \
  http://127.0.0.1:8080/api/v1/auth/whoami

# Create the owner account, then a Token for the dashboard/CLI. The response
# contains the plaintext token once; store it in a secret manager, not in git.
curl -fsS -X POST -H "Authorization: Bearer $AIOPS_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"username":"owner","display_name":"Owner","role":"admin"}' \
  http://127.0.0.1:8080/api/v1/users
curl -fsS -X POST -H "Authorization: Bearer $AIOPS_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"label":"dashboard","expires_at":"2027-01-01T00:00:00Z"}' \
  http://127.0.0.1:8080/api/v1/users/USR-REPLACE/tokens

# Revoke a Token or deactivate an account immediately.
curl -fsS -X DELETE -H "Authorization: Bearer $AIOPS_API_TOKEN" \
  http://127.0.0.1:8080/api/v1/users/USR-REPLACE/tokens/tok-REPLACE
curl -fsS -X PATCH -H "Authorization: Bearer $AIOPS_API_TOKEN" \
  -H "Content-Type: application/json" -d '{"active":false}' \
  http://127.0.0.1:8080/api/v1/users/USR-REPLACE
```

Roles: `viewer` can read Incidents, timeline, approvals, machines, inventory and
machine audit; `operator` can create/ack/resolve/transition/report Incidents
and approve/reject and report machine heartbeat/inventory; `admin` additionally
manages users, Tokens, machines and reads `/api/v1/audit/platform`. When a user
Token is used, any supplied `operator`/`approved_by` must match its username;
omitting it fills the authenticated username. The last active admin user cannot
be deactivated or demoted. Never put Token values in audit payloads or logs;
platform administration events are stored redacted and queried with
`GET /api/v1/audit/platform`.

Machine scope: admins can set `machine_scope` (a list of `machine_id`s) when
creating or updating a user, e.g.
`{"username":"lab-operator","role":"operator","machine_scope":["lab"]}`.
For non-admin users with a non-empty scope, `/machines`, machine detail,
`/scripts`, `/actions`, inventory read/upload and heartbeat are limited to
those machines; incident create/list/get/mutations and `/audit/events` are
limited to incidents assigned to those machines (an incident without
`machine_id`, including legacy rows, is visible only to global users). Out of
scope access returns `403 FORBIDDEN`. An empty list keeps legacy global
behavior; `admin` and the deployment `AIOPS_API_TOKEN` remain global. Updating
a user's scope takes effect immediately for existing tokens; scope changes are
recorded in platform audit.

The Dashboard is authenticated by the configured administrator password login
(`POST /api/v1/auth/login`, `POST /api/v1/auth/logout`,
`GET /api/v1/auth/whoami`). Passwords are stored only as scrypt hashes in the
`users.password_hash` column; browser sessions are random opaque tokens stored
as SHA-256 hashes in `user_sessions` and delivered in an `HttpOnly`,
`SameSite=Lax` cookie (automatic `Secure` behind HTTPS). Sessions expire after
`AIOPS_SESSION_TTL_SECONDS`, are revoked by logout, and are invalid immediately
when the administrator is deactivated, demoted, renamed, or its configured
password hash changes. `AIOPS_ADMIN_PASSWORD_HASH` is synchronized into the
configured administrator at startup; login is restricted to that current
configured administrator and fails closed with `AUTH_NOT_CONFIGURED` when the
username/hash pair is absent.

The Dashboard admin panel manages users (display name, role, active,
comma-separated `machine_scope`) with summary counts and shows the latest
platform administration audit events from `/api/v1/audit/platform`. It no
longer exposes API Token creation/listing/revocation; Bearer Token APIs remain
available to deployment/StackStorm, machine agents, CLI, and API clients.
Backend RBAC and machine-scope checks remain authoritative for direct API
calls. A user account can be bootstrapped with the env administrator pair:
`POST /api/v1/users` and user Token APIs are still available to API clients
using the service token; store any returned Token in the secret manager
immediately after the one-time display.

For a deployed Railway parent, configure `AIOPS_ADMIN_USERNAME`,
`AIOPS_ADMIN_PASSWORD_HASH`, and `AIOPS_ADMIN_DISPLAY_NAME` in the incident API
service variables (keep the service token only for API/StackStorm/machine
provisioning). Verify owner access by logging into the Dashboard and with
`GET /api/v1/auth/whoami` using `role=admin` (`auth_method=admin_session`), plus
`/api/v1/users` and `/api/v1/machines`.

Machine routing is described by an untracked schema-version-1 YAML file copied
from [`deploy/machines.example.yaml`](../deploy/machines.example.yaml). Each
machine has a stable `machine_id`, address, `local` or `ssh` transport,
environment/tags/aliases, enable flag, optional SSH reference names, and
its own script manifest. When `AIOPS_MACHINE_REGISTRY` is set, the Incident API
idempotently syncs machine metadata into the database on startup; configure the
same variable on the Wrapper host for execution routing. This example uses
placeholder hosts only and models `home` as the local workstation plus
`lanshi-dev` and `lab` as SSH machines — keep real hostnames, manifests, SHA-256 values and
environment variable names in local deployment files, never secrets in the
repository:

When using `deploy/docker-compose.yml`, mount the untracked config directory
read-only with `AIOPS_CONFIG_DIR` and set `AIOPS_MACHINE_REGISTRY=/config/machines.yaml`
in the deployment env file (the default mount is the tracked `deploy/` example
directory). The Wrapper host still needs its own copy of the file and referenced
machine-local manifests.

```bash
cp deploy/machines.example.yaml data/machines.yaml
AIOPS_MACHINE_REGISTRY=data/machines.yaml \
  .venv/bin/uvicorn aiops.interfaces.http.main:app --host 127.0.0.1 --port 8080

# Machine management API (admin writes, authenticated reads).
curl -fsS -H "Authorization: Bearer $AIOPS_API_TOKEN" \
  http://127.0.0.1:8080/api/v1/machines
curl -fsS -X POST -H "Authorization: Bearer $AIOPS_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"machine_id":"host-a","address":"host-a.example.invalid","transport":"ssh","environment":"production","tags":["linux"],"aliases":["prod-a"]}' \
  http://127.0.0.1:8080/api/v1/machines
curl -fsS -X POST -H "Authorization: Bearer $AIOPS_API_TOKEN" \
  http://127.0.0.1:8080/api/v1/machines/host-a/heartbeat
```

On each machine, run the read-only inventory (never executes discovered
scripts, never uploads secrets) and post its JSON report to the platform. The
report must use schema version 1, match the path `machine_id` and contain
counts/lists validated by the API; uploads update `last_seen_at` and become
the machine's latest inventory summary:

```bash
.venv/bin/aiops-scripts \
  --machine-id host-a \
  --manifest data/machines/host-a.manifest.yaml \
  --root ~/scripts --root /usr/local/bin \
  --output data/host-a-inventory.json
curl -fsS -X POST -H "Authorization: Bearer $AIOPS_API_TOKEN" \
  -H "Content-Type: application/json" \
  --data-binary @data/host-a-inventory.json \
  http://127.0.0.1:8080/api/v1/machines/host-a/inventory
curl -fsS -H "Authorization: Bearer $AIOPS_API_TOKEN" \
  http://127.0.0.1:8080/api/v1/machines/host-a/inventory
```

For a complete machine onboarding report (script inventory + systemd/cron runtime
binding audit), use the read-only report CLI. It resolves the machine manifest
from `AIOPS_MACHINE_REGISTRY` when `--manifest` is omitted, prints a combined
JSON report, and only sends an HTTP request when `--upload` is explicit. The
Bearer token is read from the named environment variable (`--api-token-env`,
default `AIOPS_API_TOKEN`), never from a CLI argument or output log:

```bash
.venv/bin/aiops-machine-report \
  --machine-id host-a \
  --machine-registry data/machines.yaml \
  --policy data/scripts-inventory-policy.yaml \
  --root ~/scripts --root /usr/local/bin \
  --output data/host-a-report.json \
  --upload --emit-incidents --api-url http://127.0.0.1:8080
```

The combined report keeps the inventory schema version 1 fields and adds
`inventory_ok`, `runtime_ok`, `runtime_bindings`, and combined `ok`. Exit codes:
`0` report and optional upload succeeded; `1` report has inventory/runtime
issues or the API rejected the upload/incident request (report is still written to `--output`);
`2` usage/config/manifest/transport error. The API validates
`runtime_bindings` (schema version 1, reference/classification counts,
uncovered list) and stores the summary; systemd/cron units referencing missing
or unmanaged script paths remain visible as `runtime_ok=false` until their
owner-approved remediation or disposition. On the current home host the
untracked `data/machines.yaml` registers `home` (aliases `local`,
`localhost`, `lanshi-ms-7d99`) with the existing `data/scripts-manifest.yaml`; the real local
report and runtime finding are under gitignored `data/` and are not copied into
this repository.

`--emit-incidents` requires `--upload`; after the report upload succeeds, the
CLI creates or deduplicates one Incident per actionable finding through
`POST /api/v1/incidents` with `source=script-audit`,
`service=script-management`, `target`/`machine_id` set to the machine ID, and a
stable `script-audit-<digest>` fingerprint. Runtime uncovered references and
`runtime_drift` policy items are `medium`; manifest drift/missing/unreadable
and `security_blocked` policy items are `high`. Alert payloads carry only
category/path/unit/report metadata and recommended actions — never secret
values; the CLI prints created/deduplicated counts and never prints the Token.
Re-running the report does not duplicate Incidents; it increments the existing
Incident dedup count. This loop only records findings in the platform Incident
lifecycle; it does not modify scripts, systemd units, or host state.

Inventory screening policy precedence: managed manifest paths remain first;
any explicit policy rule (for example `security_blocked`, `duplicate_copy`,
`out_of_scope`, `dev_tooling`) is a reviewed disposition and applies before
generic duplicate grouping; duplicate remains the fallback for unreviewed
copies; otherwise the script is `unmanaged`. On the current control host the
reviewed policy dispositions remove all unreviewed duplicate classifications,
and `auto-clean.sh` is registered in the local manifest as the high-risk gated
Action `host.auto_clean.apply` (fixed `--yes` argv, SHA-256 checked, requires
human approval; never executed by the audit). The generated report creates or
deduplicates five local script-audit Incidents (three security-blocked, one
runtime drift, one missing systemd script path), which remain visible in the
Incident Dashboard for owner-approved remediation.

### Masked inline-credential scanning

Use the standalone scanner for a masked review without uploading anything, or
add `--secret-scan` to `aiops-machine-report` to include the same masked
section (`secret_scan` / `secret_ok`) in the uploaded report:

```bash
.venv/bin/python -m aiops.infrastructure.secret_scan \
  --inventory data/machine-scripts-inventory-policy-resolved.json \
  --output data/local-secret-scan.json

.venv/bin/python -m aiops.infrastructure.machine_report \
  --machine-id host-a \
  --machine-registry data/machines.yaml \
  --root ~/scripts --root /usr/local/bin \
  --secret-scan --upload --emit-incidents --api-url http://127.0.0.1:8080
```

The scanner recognizes sensitive-key assignments (`password`, `secret`,
`token`, `api_token`, `api_key`, `cookie_secret`, etc.) and common token
prefixes, skips comments/env references/placeholders, and never writes matched
values: findings contain only `path`, `line`, `kind`, `key`, `severity`, and
`fingerprint`. CLI exit codes are `0` no findings, `1` findings, `2`
usage/input error; `--inventory` and `--root` can be combined. The API strictly
allowlists the masked finding fields and rejects any extra field such as
`value` with 422, so raw credentials cannot be stored through the inventory
endpoint. `--emit-incidents` creates a high `ScriptSecretFinding` Incident per
unreviewed path (stable fingerprint, no values in alert), while paths already
classified `security_blocked` skip secret Incident duplication. On the current
control host the scan of 120 scripts produced 4 masked findings (three panel
copies with key `secret` at line 33 and the update script with `api_token` at
line 6); all are already `security_blocked`, so the existing 5 script-audit
Incidents were deduplicated rather than duplicated, and no raw value was
printed or stored.

Incident creation accepts optional `machine_id`; if omitted, a target matching
a registered machine ID/name/address/alias resolves to it. Unknown or disabled
explicit machines return `MACHINE_NOT_FOUND`/`MACHINE_DISABLED`; unmatched
legacy targets still work with `machine_id: null`. Use:

```bash
curl -fsS -H "Authorization: Bearer $AIOPS_API_TOKEN" \
  "http://127.0.0.1:8080/api/v1/incidents?machine_id=host-a"
curl -fsS -H "Authorization: Bearer $AIOPS_API_TOKEN" \
  "http://127.0.0.1:8080/api/v1/audit/events?machine_id=host-a"
```

The Dashboard pulls `/api/v1/machines` into the machine filter and a machine
center table, and shows the current authenticated user. Its registration form
posts metadata only; execution routing still lives in `AIOPS_MACHINE_REGISTRY`
on the Wrapper host. Per-machine script Actions are available only on that
machine's manifest: a target mapped to an SSH machine runs remote
`sha256sum` (when a digest is declared) plus fixed-argv `bash` through the
configured SSH account; missing/disabled/unknown machines and unregistered
script Actions are rejected before execution. Built-in Linux/Docker/K8s runner
actions still require `AIOPS_LINUX_ALLOWED_HOSTS` / container / namespace
allowlists. Deduplication remains keyed by `source + fingerprint`, so alert
producers covering multiple machines should include the machine/instance
identity in their fingerprint. The registry file is the routing source of
truth: on startup its machine metadata overwrites API edits for machines
listed in the file, while API-only machines remain unchanged. Existing SSH
code follows the deployment's host-key policy; production should pin host keys
and use a least-privilege account.

Machine script and action catalogs are read-only APIs for unified inspection.
Click a machine row in the Dashboard to open its detail panel (summary, runtime
findings, filterable script inventory table, and registered Action metadata).
The same data is available directly:

```bash
# Inventory rows (scanned scripts on the current home host) with filters.
curl -fsS -H "Authorization: Bearer $AIOPS_API_TOKEN" \
  "http://127.0.0.1:8080/api/v1/machines/home/scripts?limit=200"
curl -fsS -H "Authorization: Bearer $AIOPS_API_TOKEN" \
  "http://127.0.0.1:8080/api/v1/machines/home/scripts?status=managed&policy_category=&q="

# Registered Action metadata on the current home host without
# script source or secret values.
curl -fsS -H "Authorization: Bearer $AIOPS_API_TOKEN" \
  "http://127.0.0.1:8080/api/v1/machines/home/actions"

# Redacted aggregate history of inventory uploads for this machine.
curl -fsS -H "Authorization: Bearer $AIOPS_API_TOKEN" \
  "http://127.0.0.1:8080/api/v1/machines/home/inventory/history?limit=20"
```

`scripts` accepts `status`, `policy_category`, `q`, `limit` (1–500), `offset`
and returns `items`/`scripts`, `total`, counts, policy categories,
`manifest_scripts`, and runtime bindings/uncovered findings; a machine without
an uploaded inventory returns 404. `actions` prefers the sanitized
`action_catalog` uploaded in the latest inventory report (`catalog_source:
inventory_report`) so a central Railway control plane can show registered
actions without local manifest files; otherwise it resolves the manifest from
stored `manifest_path` or the machine registry (`catalog_source: local_manifest`)
and returns 503 `MACHINE_MANIFEST_UNAVAILABLE` when both are absent/invalid.
The catalog includes risk/human approval/auto-execute/read-only/timeout/schema/
source reference plus relative `manifest_reference`, and never includes argv,
script contents, absolute script paths or secret values.

Inventory policy also annotates unreadable candidates matching an explicit
reviewed rule: entries remain under `unreadable` (with `error`,
`policy_category`, `policy_reason`), are counted in
`unreadable_policy_categories`, and remain visible through `/scripts` and the
Dashboard notes panel. Duplicate content groups include `managed_paths`,
`dispositioned_paths`, and `unreviewed_paths`; `counts.duplicate_groups` keeps
the raw content-group count while `counts.unreviewed_duplicate_groups` reports
only groups still containing an unreviewed `duplicate` copy. On the current
control host `/usr/local/bin/send_sms.py` is explicitly classified as
`root_owned_dependency` (unreadable; content/hash verification requires
root/owner authorization), and all 9 raw duplicate groups have no unreviewed
copies. `/scripts` exposes both `unreadable` and `duplicate_groups` for
Dashboard inspection; unreviewed duplicates remain actionable.

Two newly appeared browser-login helpers under `/home/lanshi/aTrust-of-CSU/`
(`atrust-chrome-cookie-keys.py`, `atrust-chrome-cookies.mjs`) were reviewed and
explicitly dispositioned `out_of_scope` (desktop keyring/browser-profile cookie
helpers; not eligible for Action Wrapper or automated execution). The current
control host inventory is 120 scanned / 18 managed / 0 duplicate / 0 unmanaged
/ 102 policy-ignored / 1 unreadable (`root_owned_dependency`) / 21 manifest-ok,
9 raw duplicate groups (0 unreviewed); the uploaded report carries 21 sanitized
`action_catalog` entries and `/actions` reads them from the inventory report.

`GET /api/v1/machines/{id}/inventory/history?limit=&offset=` (limit 1–100)
returns newest-first `items`/`events`, `total`, `limit` and `offset` from
`platform_audit_events` entries with action `machine_inventory_reported` for
that machine; unknown machines return 404 and the endpoint follows
`machine_scope` like other machine reads. Each `details` object contains only
redacted aggregate metadata: `ok`, `inventory_ok`, `counts`, `policy_categories`,
`unreadable_policy_categories`, `unreadable_count`, `runtime_ok`,
`runtime_uncovered_count`, `masked_scan_ok`, `masked_findings_count`,
`masked_unreadable_count`, `action_catalog_count`, `duplicate_groups`,
`unreviewed_duplicate_groups` and `generated_at` (never script paths, findings,
argv or secret values). `masked_*` names deliberately avoid platform sensitive
key patterns so aggregate booleans/counts are not replaced by `[REDACTED]`.
Existing older audit events with only `ok`/`counts`/`generated_at` remain
readable; the Dashboard history table shows `-` for unavailable fields. On the
current control host the newest entry reports the 120-script inventory summary
with `action_catalog_count=21`, `masked_findings_count=4`,
`runtime_uncovered_count=1`, `unreadable_count=1`,
`duplicate_groups=9`/`unreviewed_duplicate_groups=0` and the same 5
script-audit Incidents deduplicated.

Each successful inventory upload also stores a versioned snapshot in
`machine_inventory_snapshots` (retained per machine up to the newest 20
`SNAPSHOT_RETENTION` entries) and computes `inventory_changes` against the
previous report: added/removed scripts, status changes, script metadata
changes (`policy_category`, `policy_reason`, `sha256`, `duplicate_count`,
`executable`), manifest added/removed/changed entries (status,
`expected_sha256`, `actual_sha256`, `reference`, `source`, `category`, `path`),
action catalog added/removed entries and metadata field changes (risk/approval/
auto-execute/read-only/schema/source reference/etc.), count changes and
runtime/masked-scan state flips. The upload response adds `snapshot_id` and
`inventory_changes` (`available:false, first_report:true` on first upload);
the platform audit history event retains only the aggregate
`inventory_changes` summary (no script paths, metadata field names, argv,
schemas or secret values). `action_catalog_changed` entries in the diff API
carry only `name` and `changed_fields` (not schema/description values). Query
retained snapshots and
diffs with:

```bash
curl -fsS -H "Authorization: Bearer $AIOPS_API_TOKEN" \
  "http://127.0.0.1:8080/api/v1/machines/home/inventory/snapshots?limit=20"
curl -fsS -H "Authorization: Bearer $AIOPS_API_TOKEN" \
  "http://127.0.0.1:8080/api/v1/machines/home/inventory/snapshots/1"
curl -fsS -H "Authorization: Bearer $AIOPS_API_TOKEN" \
  "http://127.0.0.1:8080/api/v1/machines/home/inventory/diff"
```

`/inventory/snapshots` accepts `limit` (1–100) and `offset`, returns sanitized
snapshot summaries (`snapshot_id`, `received_at`, `generated_at`, `ok`,
`counts`, `policy_categories`, `uploaded_by`, `report_sha256`) without the
full report; the detail endpoint returns the stored report JSON for authorized
machine readers. `/inventory/diff` compares the newest two snapshots by
default, or explicit `from_snapshot_id`/`to_snapshot_id` belonging to the same
machine; unknown snapshots return 404 and there is no diff until a previous
snapshot exists (`available:false`). When no prior inventory exists at all,
the upload diff is `available:false, first_report:true`; on an upgraded
database with an existing latest inventory, the first snapshot diff compares
against that stored report so `available:true` and `changed` reflects real
differences. All three endpoints enforce
`machine_scope` 403 and unknown machine 404 like the other machine reads.
The Dashboard history table appends `首次上报` / `变更 +N/-M status K meta M
manifest L catalog C counts D` / `无变更` from the aggregate audit summary when
present; older events just show the prior summary. Each new inventory audit
event also records the integer `snapshot_id` (no paths or secrets), and the
Dashboard history table shows a Snapshot column with a “查看差异” button for
that event. Clicking the button calls
`GET /api/v1/machines/{id}/inventory/diff?to_snapshot_id=<id>` and displays the
comparison JSON in the machine detail panel; for a machine's first snapshot the
diff shows `available:false`. Old events without `snapshot_id` show `-` and no
button. PostgreSQL migration `0004_machine_inventory_snapshots.sql`
is idempotent; existing SQLite databases get the new table automatically via
`create_all`.

Incident detail in the Dashboard shows the raw `alert` audit payload (including
script-audit path/unit/reason/recommended action metadata), a “查看机器详情”
link when `machine_id` is present, and for non-terminal Incidents
(`CLOSED`/`SUPPRESSED` hide/disable the action forms) explicit
“给 dsh-pi 的处理方向”、“确认告警”/“人工关闭” handling forms. The guidance
form calls `POST /api/v1/incidents/{id}/guidance`: it stores the redacted
operator direction on the Incident, appends an `operator_guidance` timeline
event, supersedes pending approvals, and returns the Incident to
`AI_ANALYZING`; the host worker includes `operator_guidance` in the redacted
dsh-pi context and re-diagnoses under the same schema/policy limits.
Acknowledge calls
`POST /api/v1/incidents/{id}/ack` with a unique request ID and optional
disposition note; manual close calls `/resolve` with `manual_close=true`, a
required operator-entered disposition note, and the note recorded in both
timeline input and resolution. Authenticated operators use their username
automatically. The Dashboard actions only record human decisions in Incident
API — they do not remediate the host, rotate credentials, or alter
scripts/systemd.

For fleet liveness without rescanning scripts, run the lightweight heartbeat
client (it only renews `last_seen_at`/online status; inventory, script counts,
Actions and Incidents remain unchanged). The Token is read from the named
environment variable, never printed:

```bash
AIOPS_MACHINE_ID=host-a AIOPS_INCIDENT_API_URL=http://127.0.0.1:8080 \
  .venv/bin/python -m aiops.workers.machine_heartbeat

# Optional external schedule (documented only; not installed by this repo):
# */2 * * * * cd /opt/aiops && AIOPS_MACHINE_ID=host-a \
#   .venv/bin/python -m aiops.workers.machine_heartbeat >> /var/log/aiops-heartbeat.log 2>&1
```

Exit codes: `0` heartbeat accepted; `1` API rejection/HTTP error (for example
401/404); `2` usage/config/transport error (missing machine ID or token env,
invalid ID, timeout, connection failure). The CLI accepts `--machine-id`,
`--api-url`, `--api-token-env` (default `AIOPS_API_TOKEN`) and
`--request-timeout`. A heartbeat for the current home host changes
`home` from `offline` to `online`, updates `last_seen_at`, and leaves
120 scripts/18 managed/102 ignored/21 Actions/5 script-audit Incidents unchanged
(after the two reviewed `out_of_scope` dispositions).

## Database migrations and backup

Apply the idempotent PostgreSQL migrations (`0001_initial.sql` …
`0012_outbox_events.sql`, contiguous and transactional; baseline checked by
`tests/test_migration_baseline.py`) before starting the API:

```bash
python -m aiops.infrastructure.persistence.migrate --database-url "$AIOPS_DATABASE_URL"
```

The forward migrations are idempotent; rollback is backup/restore driven (see
below). Optional destructive down scripts under `migrations/postgres/down/`
require a verified backup and explicit owner approval and are never auto-applied
by `aiops.infrastructure.persistence.migrate`. The outbox rollback is
`migrations/postgres/down/0012_outbox_events.sql`.

### State ownership and retention

PostgreSQL is the authoritative control-plane store: incidents, events,
approvals, users/sessions/tokens, machines/inventory, jobs/logs, maintenance
windows, automation/governance records, platform audit, and `outbox_events`
(Job lifecycle `JobQueued`/`JobClaimed`/`JobCompleted`/`JobFailed`, Incident
`IncidentTransitioned`, and Approval `ApprovalRequested`/`ApprovalDecided` events
delivered by `OutboxDispatcher` with per-event `published_at` acknowledgement). Optional API background dispatch is controlled
by `AIOPS_OUTBOX_DISPATCH_ENABLED` (default false), interval
`AIOPS_OUTBOX_DISPATCH_INTERVAL_SECONDS` (default 5), batch
`AIOPS_OUTBOX_DISPATCH_BATCH_SIZE` (default 100), and published-row retention
`AIOPS_OUTBOX_RETENTION_DAYS` (default 30); the default handler emits sanitized
event metadata, never payload secrets.

Local SQLite files are execution-plane short-lived state only:

- `AIOPS_ACTION_STATE_DB` (`action_state.db`): Action Wrapper idempotency lock/
  result rows (`action_executions`). Finished rows older than
  `AIOPS_ACTION_STATE_RETENTION_DAYS` (default 30) are pruned at wrapper start;
  stale `in_progress` rows are never auto-replayed and are retained for
  operator inspection.
- `AIOPS_TRIAGE_STATE_DB` (`triage_state.db`): triage worker retry/notification
  stage records (`triage_state`). Terminal `done` rows older than
  `AIOPS_TRIAGE_STATE_RETENTION_DAYS` (default 7) are pruned at worker start;
  pending/awaiting-human rows remain owned by the PostgreSQL Incident state.

`tests/test_state_boundary.py` verifies the local SQLite stores contain no
control-plane tables and enforces retention behavior.

Backups are an operations responsibility confirmed in ADR-001. Drill commands
(run only with authorization and against the intended host):

```bash
# PostgreSQL logical backup and restore drill
pg_dump --format=custom --file=aiops-$(date -u +%Y%m%dT%H%M%SZ).dump "$AIOPS_DATABASE_URL"
pg_restore --clean --if-exists --dbname="$AIOPS_DATABASE_URL" aiops-YYYYMMDDTHHMMSSZ.dump

# Action idempotency SQLite (copy only while writer is stopped or use sqlite backup)
sqlite3 "$AIOPS_ACTION_STATE_DB" ".backup 'action-state-$(date -u +%Y%m%dT%H%M%SZ).db'"
```

Restart drill: stop the API, restart it against the same PostgreSQL and action
state volume, then verify `GET /api/v1/incidents/{id}` and its timeline retain
`AWAITING_HUMAN` / pending approval state and that a repeated Action Wrapper
call returns `duplicate: true` without re-running the script. Automated
restart/persistence coverage lives in `tests/test_persistence.py` and
`tests/test_action_wrapper.py`; production restart requires separate approval.

## Machine-local script management

Existing operational scripts stay at their deployment paths and are never
copied or rewritten into this repository. Create a machine-local manifest
(untracked, for example `data/scripts-manifest.yaml`) from
[`deploy/scripts.manifest.example.yaml`](../deploy/scripts.manifest.example.yaml).
The manifest maps Action names to script paths (environment placeholders and
`~` are expanded), records an optional SHA-256 digest for integrity checking,
and carries logical `reference`, `source` and `category` metadata. Built-in
script Actions accept path, digest and metadata overrides; additional Actions
declare a closed JSON Schema and an argv mapping (`param`, optional `flag`, or
`when` for boolean literal flags). Wrapper execution still uses fixed argv
lists without a shell, and verifies the manifest SHA-256 before running.
`AIOPS_PROD_SCRIPTS_ENABLED=false` disables all script execution.

A machine registry entry may declare `catalog: /abs/path/catalog.yaml` instead of
`manifest:` to use the unified schema (`schema_version: 1`, `roots`, `actions`,
`ignored`); declaring both is rejected. Local machines without an explicit path
fall back to `AIOPS_HOST_CATALOG` then `AIOPS_SCRIPT_MANIFEST`.

The manifest may also declare optional top-level `roots` (a list of paths)
used by `aiops-machine-report`/`aiops-scripts` as default scan roots when
neither `--root` nor `AIOPS_SCRIPT_ROOTS` is provided. Root entries expand
`${ENV}`/`~`, resolve relative to the manifest file, are deduplicated in order
and capped at 256 entries. Precedence is `--root` > `AIOPS_SCRIPT_ROOTS` >
manifest `roots`; an invalid `roots` list fails with exit code `2`. The
current local untracked manifest declares the control host's 15 roots, so the
report/inventory commands can run without repeating `--root` while
`roots` in the uploaded report records exactly what was scanned.

```bash
# Inspect registered Actions, including manifest-managed scripts.
AIOPS_SCRIPT_MANIFEST=data/scripts-manifest.yaml \
AIOPS_ALLOWED_TARGETS=local \
.venv/bin/python -m aiops.infrastructure.execution.action_wrapper --list-actions

# Side-effect-free preflight: validates contract fields, target/action
# registration, machine routing, schema and unsafe-value rules; returns
# metadata (risk/requires_human/read_only/timeout/source_script) and
# result.would_execute=false. It never runs handlers/health checks or writes
# idempotency state, and does not replace approval.
printf '%s\n' '{"incident_id":"INC-2026-REAL0001","action":"host.auto_clean.apply","target":"local","params":{}}' |
AIOPS_SCRIPT_MANIFEST=data/scripts-manifest.yaml \
AIOPS_ALLOWED_TARGETS=local \
.venv/bin/python -m aiops.infrastructure.execution.action_wrapper --validate-only

# Run a registered read-only Action with the unified JSON contract.
printf '%s\n' '{"incident_id":"INC-2026-REAL0001","action":"network.status","target":"local","params":{}}' |
AIOPS_SCRIPT_MANIFEST=data/scripts-manifest.yaml \
AIOPS_ALLOWED_TARGETS=local \
.venv/bin/python -m aiops.infrastructure.execution.action_wrapper

# Read-only inventory of scattered scripts and manifest integrity check.
# Uses manifest top-level roots when --root/AIOPS_SCRIPT_ROOTS are absent.
.venv/bin/python -m aiops.infrastructure.script_inventory \
  --manifest data/scripts-manifest.yaml \
  --output data/machine-scripts-inventory.json

# Real-machine checks against the actual scripts (skipped in normal CI runs).
AIOPS_SCRIPT_MANIFEST=data/scripts-manifest.yaml \
.venv/bin/pytest -q tests/test_machine_scripts_real.py
```

The inventory command never executes discovered files. It reports manifest
entries as `ok`, `drift`, `missing`, `unreadable` or `unverified`, classifies
scanned scripts as `managed`, `duplicate`, `unmanaged` etc., and exits `0` when
all manifest entries are consistent, `1` when any entry is `drift`, `missing`
or `unreadable`, and `2` for invalid arguments or manifest errors. Files too
large or host-specific to manage stay listed as unmanaged candidates for
follow-up. High-risk scripts may be registered for contract and approval
testing, but side-effect execution still requires explicit authorization.

`--validate-only` (or `ActionWrapper.validate_payload`/`validate_stdin`) shares
the exact validation path used before execution: top-level fields,
`incident_id`/`action`/`target` syntax, target allowlist and per-machine
routing/disabled-machine checks, Action JSON Schema, free-text field policy
and shell-metacharacter rejection. Success returns the normal wrapper output
shape with `result.valid: true`, `result.would_execute: false`, and Action
metadata including `machine_id` (when routed), `risk_level`,
`requires_human`, `auto_execute`, `read_only`, `deduplicate`,
`timeout_seconds`, `category` and `source_script`; failure uses the same exit
codes as execution (`2` validation, `3` unknown action, `4` forbidden target).
It does not invoke handlers or health checks, does not read/write the
idempotency store, and the CLI disables the action-state DB path so no SQLite
file is created. `--validate-only` is mutually exclusive with
`--list-actions`. It does not verify remote host script existence/hash or
grant execution permission.

An optional machine-local screening policy can classify reviewed non-managed
candidates instead of leaving them as `unmanaged` noise. Policy format:

```yaml
schema_version: 1
exclude:
  - pattern: "/usr/local/bin/vcf-*"
    category: third_party_tools
    reason: vendored scientific tool wrapper
```

`pattern` is matched against the resolved absolute script path with shell
glob semantics (`fnmatch`). Managed scripts take precedence over policy rules;
any explicit policy disposition takes precedence over duplicate classification
so reviewed copies (including credential-bearing ones) do not hide as
unreviewed duplicates; duplicate remains the fallback for unreviewed copies.
The inventory output
adds `policy`, `policy_rule_count`, `counts.ignored`, `policy_categories`, and
per-script `policy_category` / `policy_reason` fields. Keep the real policy
file under gitignored `data/` and pass `--policy data/scripts-inventory-policy.yaml`
or set `AIOPS_SCRIPT_INVENTORY_POLICY`.

To catch scripts started by systemd or cron that were never scanned, run:

```bash
.venv/bin/aiops-runtime-audit \
  --inventory data/machine-scripts-inventory-policy-resolved.json \
  --unit-dir /etc/systemd/system \
  --unit-dir /home/$USER/.config/systemd/user \
  --cron-dir /etc/cron.d \
  --output data/runtime-binding-audit.json
```

It reads only `ExecStart`/`ExecStop`/`ExecReload` directives and cron commands
(never environment/secret lines), compares referenced local script paths with
the inventory status map, and exits `1` when an existing script or missing path
is not covered by `managed`, `duplicate`, `ignored` or a known external
binary/symlink classification. A symlink to a non-script executable (for
example `/usr/local/bin/frpc -> /usr/local/frpc`) is classified as
`symlink_external_tool` and covered; a symlink to another script remains
`symlink_other` and uncovered until reviewed. Systemd/cron journal files are not executed or
modified.

## Notification and callback flow

1. Create a pending approval in Incident API (`/approval-requests` or workflow
   `/transition` to `AWAITING_HUMAN`) bound to action and params hash.
2. Send the notification through `aiops.notify_approval`, which calls the
   existing notification-hub `/notify`. Rich hubs can enable `actions: true`,
   `callback_url` and bounded TTL and then bind the returned action id through
   `/approval-actions`; the Railway MagicPush gateway uses
   `AIOPS_NOTIFICATION_ACTIONS_ENABLED=false` (generic payload + Dashboard
   link) instead.
3. notification-hub signs its callback with
   `HMAC-SHA256(secret, timestamp + "." + rawBody)` in `X-Notify-Signature`.
4. Incident API verifies timestamp window, signature, action id, expiry,
   incident state, action and params hash before approving, rejecting, recording
   takeover, or closing. `confirm` maps to `approve`; `cancel` maps to `reject`.
   Replays return the stored result; conflicting decisions are rejected.

The notification-hub `confirm` link is a one-time capability, not proof of
platform approval by itself; Incident API always re-checks its local binding.

### Local dsh-pi diagnosis agent

Our own `dsh-pi` CLI can act as the AI diagnosis backend without OpenClaw:

```bash
# Requires a working dsh-pi profile/credential store in HOME or AIOPS_DSH_PI_HOME.
set -a; . data/aiops-agent-worker.env; set +a
.venv/bin/python -m aiops.infrastructure.integrations.ai.dsh_pi \
  --incident INC-2026-5718D60403 --no-write --notify

# Optional full write path (only when incident is in AI_ANALYZING):
.venv/bin/python -m aiops.infrastructure.integrations.ai.dsh_pi \
  --incident INC-2026-XXXX --advance --notify
```

`dsh_pi.py` reuses the same `build_ai_input` redaction, strict JSON schema,
`review_ai_output` Action whitelist/risk policy, and `/ai-diagnosis` write path
as the OpenClaw adapter. It invokes `dsh-pi -p` with no shell, strips
`AIOPS_*` token/secret env values from the subprocess environment, redacts
errors, parses one strict JSON object, and only writes when the token has
permission and the incident is in `AI_ANALYZING` (`--advance` performs
`RECEIVED -> REMEDIATING -> AI_ANALYZING`). `--notify` sends a generic
diagnosis/approval message through the configured notification-hub and never
executes host scripts.

### Auto-triage worker (dsh-pi SDK + Feishu escalation)

`python -m aiops.workers.triage_worker` (console script `aiops-triage-worker`) is a
host-side daemon that closes the alert-to-handling loop without putting the
dsh-pi runtime or credentials into the Railway control-plane container:

1. Poll recent `RECEIVED` / `AI_ANALYZING` Incidents from the Incident API
   (default every 15s; incidents older than `AIOPS_TRIAGE_MAX_AGE_SECONDS`
   are ignored so historical backlogs are not replayed).
2. Advance `RECEIVED -> REMEDIATING -> AI_ANALYZING` and call the DeepSeek
   Harness Python SDK (`deepseek-harness-sdk`) with `AIOPS_DSH_PI_DSH_BIN`
   pointing at a dsh-pi build that exposes the new `dsh-pi sdk` server and
   `AIOPS_DSH_PI_PROFILE=sdk`. dsh-pi's launcher runs the built-in SDK profile
   with its bundled SDK patch, mounting the dsh-pi host row (persona / rules /
   skills), SQLite sessions and encrypted credentials, shared skill roots, and
   the saved provider catalog; stdout carries only JSON-RPC frames while
   diagnostics stay on stderr. The worker's prompt contains only redacted
   incident context and the local Action catalog; `AIOPS_*` secret env vars
   are hidden while the SDK subprocess starts. Output is validated by the
   existing strict schema, Action whitelist, and local risk policy, including
   optional `proposed_params`.
   An operator can submit a handling direction from the Incident detail page
   (`POST /api/v1/incidents/{id}/guidance`); it is redacted and passed to
   dsh-pi as `operator_guidance`, while pending approvals from the previous
   diagnosis are marked `superseded` and the Incident returns to
   `AI_ANALYZING`.
   Model routes are retried in order: primary
   `AIOPS_DSH_PI_PROVIDER`/`AIOPS_DSH_PI_MODEL`, then each
   `AIOPS_DSH_PI_FALLBACK_MODELS` `provider:model` entry. An upstream
   error/quota exhaustion, invocation timeout, invalid output or invalid
   response moves to the next route; the SDK turn/end failure is classified
   (quota/rate-limit vs generic upstream error) and surfaced in the escalation
   reason. If every route fails due to quota exhaustion or rate limiting, the
   Incident stays in `AI_ANALYZING` and the Worker retries it with bounded
   exponential backoff (`AIOPS_TRIAGE_QUOTA_RETRY_BASE_SECONDS`, doubling per
   consecutive failure up to `AIOPS_TRIAGE_QUOTA_RETRY_MAX_SECONDS`). After
   `AIOPS_TRIAGE_QUOTA_RETRY_MAX_ATTEMPTS` consecutive quota failures the
   Worker escalates to human once; other failures escalate immediately. Each
   attempt uses a fresh harness for its route and closes failed harnesses, and
   the final output still passes the same strict schema and local policy.
3. If the local policy says `auto_executable` and the proposed action is a
   non-read-only remediation (not `notify.send`) with schema-valid parameters,
   execute it through the controlled Action Wrapper, report the result and
   health check, and let the Incident close on success. Read-only,
   notification-only, missing-parameter, or disallowed actions never execute
   automatically.
4. If dsh-pi fails, validation/policy rejects the output, the action fails or
   an incident cannot be automatically fixed, transition the Incident to
   `ESCALATED` and send a generic human-intervention notification to the
   configured channel (set `AIOPS_TRIAGE_NOTIFICATION_CHANNEL=feishu` for the
   Feishu channel on the existing notification-hub). Incidents awaiting human
   approval (`AWAITING_HUMAN`) send the approval card instead, using the
   same channel. Notification failures stay pending in the local SQLite
   state and retry on the next poll; no notification is silently dropped.

Install the optional SDK on the host worker:

```bash
uv pip install --python .venv/bin/python -e '.[triage]'
cp deploy/triage-worker.env.example data/aiops-triage-worker.env
chmod 600 data/aiops-triage-worker.env
# Edit the untracked env: API URL/token, DSH home/provider/model, notification-hub.
set -a; . data/aiops-triage-worker.env; set +a
.venv/bin/python -m aiops.workers.triage_worker --once
.venv/bin/python -m aiops.workers.triage_worker
```

Use a systemd user service or the existing host process supervisor for
continuous operation. `AIOPS_DSH_PI_DSH_HOME` must be a writable path for the
Python SDK (dsh-pi itself still uses its own private data directory for
persisted sessions and encrypted credentials); `AIOPS_DSH_PI_DSH_BIN` must
resolve to an SDK-enabled dsh-pi build whose saved provider/model route
matches `AIOPS_DSH_PI_PROVIDER`/`AIOPS_DSH_PI_MODEL`. Because dsh-pi is a Bun
entrypoint that also invokes Node at runtime, the service `PATH` must include
both the Bun and Node installation directories (as in
`deploy/triage-worker.env.example`); the unified `deploy/entrypoint.sh` triage
role also prepends `$HOME/.bun/bin` or `$BUN_INSTALL/bin` when present, and the
SDK client adds Bun's standard `$HOME/.bun/bin` directory to the subprocess
`PATH` before startup. Each Incident exposes a `dsh_pi_permission_mode`
selector in the Dashboard (`read-only`, `workspace-write` or
`danger-full-access`); the worker reads it for the next dsh-pi diagnosis. When
the selected mode makes dsh-pi request tool permission, the worker creates a
pending permission request and waits up to
`AIOPS_DSH_PI_PERMISSION_TIMEOUT_SECONDS` while the Dashboard shows
one-shot **批准一次 / 拒绝** controls. Decisions are scoped to the Incident,
operator-authenticated and recorded on its timeline. For a persistent Docker worker, build
`deploy/triage-worker.Dockerfile` (it copies Node into the Python image and
installs `.[triage]`, and defaults to non-root UID/GID 1000), mount the dsh-pi
checkout and its data directory, and
run with `--user "$(id -u):$(id -g)"` matching the mounted dsh-pi data owner
(dsh-pi rejects `credentials.key` owned by another user, which surfaces as
`MISSING_CREDENTIAL` in SDK turns). Use container-local paths: keep
`AIOPS_TRIAGE_STATE_DB` /
`AIOPS_ACTION_STATE_DB` under `/var/lib/aiops`, writable
`AIOPS_DSH_PI_DSH_HOME` and `AIOPS_REPOSITORY_ROOT` under `/var/lib/aiops`,
and an empty or mounted `AIOPS_SCRIPT_MANIFEST`. Do not mount the workspace
root into the container just to satisfy paths; it contains local secrets.
The worker's Action Wrapper
allowlists (`AIOPS_ALLOWED_TARGETS`, `AIOPS_LINUX_ALLOWED_HOSTS`, optional
manifest) determine which low-risk actions may actually run; medium/high
risk actions remain human-approved. The Worker's `AIOPS_API_TOKEN` must be the
parent service token, not a user token; otherwise the parent rejects
`feishu-thread` binding with `403 FORBIDDEN`. Give the Worker a JSON log
rotation policy and explicit memory/CPU/PID limits (see the `docker run`
example below), and verify logs for `feishu card thread binding failed` after
restarting it.

### Feishu group @mention bot trigger

The Feishu channel on the existing notification-hub is an outbound group
custom-webhook bot: it can send messages but cannot receive `@` mentions.
To let users `@运维机器人` in a Feishu group to trigger dsh-pi, use a Feishu
self-built app bot and point its event subscription to:

```text
POST https://aiops.lanshi.dev/api/v1/feishu/events
```

Feishu console prerequisites:

1. Enable the app's bot capability and add the app bot to the target group.
2. Under Events and Callbacks, choose HTTP callback and set the request URL
   above; configure the Verification Token and optionally an Encrypt Key.
3. Subscribe to `im.message.receive_v1` and grant the group @mention read
   permission (`im:message.group_at_msg:readonly`, or the legacy
   `im:message.group_at_msg`) plus `im:message:send_as_bot` (or `im:message`)
   so the bot can reply in the message thread.
4. Set `AIOPS_FEISHU_EVENT_VERIFICATION_TOKEN`; if Encrypt Key is configured,
   also set `AIOPS_FEISHU_EVENT_ENCRYPT_KEY`. Set `AIOPS_FEISHU_APP_ID` and
   `AIOPS_FEISHU_APP_SECRET` for replies, and configure
   `AIOPS_FEISHU_ALLOWED_CHAT_IDS` and/or `AIOPS_FEISHU_ALLOWED_OPEN_IDS`.
   When both allowlists are set, both must match. Set
   `AIOPS_FEISHU_BOT_OPEN_ID` when multiple bots share the group.

Behavior and safety:

- The endpoint answers Feishu URL verification challenges, verifies the
  Verification Token and optional `X-Lark-Signature` (when Encrypt Key is
  configured), decrypts `{"encrypt": ...}` events, and ignores non-group,
  non-text, non-user, unmentioned, non-allowlisted, or empty messages.
- A new top-level request without an incident reference creates one `source=feishu` Incident
  (`alert.kind=feishu_operator_request`, with the stripped message text and
  Feishu metadata) using `AIOPS_FEISHU_DEFAULT_TARGET` / `SERVICE` /
  `SEVERITY`; the existing host auto-triage Worker then picks up the new
  `RECEIVED` Incident for dsh-pi diagnosis under the same schema, policy and
  approval rules.
- `message_id` is persisted in `feishu_message_receipts` (PostgreSQL migration
  `0007_feishu_message_receipts.sql`) so Feishu retries do not create
  duplicate Incidents or replies. The bot replies in the source thread with
  the Incident ID and Dashboard link.
- `@` mention is **not** user authentication. Do not leave both allowlists
  empty; events are ignored if neither is configured. If group members are
  not trusted to trigger automated remediation, set
  `AIOPS_TRIAGE_EXECUTE_ACTIONS=false` on the host Worker (diagnosis and
  escalation still run) or use a dedicated allowlisted operations group.
- Keep the Feishu App Secret, Verification Token and Encrypt Key in Railway
  service variables/secret manager; never commit them. Rotate the App Secret
  if it was shared in chat or logs.

### Continue an incident in Feishu

Deploy the API before the triage Worker. Configure the same operations group
as `AIOPS_FEISHU_APPROVAL_CHAT_ID` on both services, include it in
`AIOPS_FEISHU_ALLOWED_CHAT_IDS`, and list the operators in
`AIOPS_FEISHU_ALLOWED_OPEN_IDS`. Enable `AIOPS_FEISHU_APPROVAL_CARDS_ENABLED`
on the Worker and configure the bot credentials there as well. Keep the bot
and machine alerts in that group. The Worker must use the parent service token
(`AIOPS_API_TOKEN`, `service_token` auth), not a user token, to register the
message ID of a delivered diagnosis or approval card; using a user token is
rejected by the parent and logged as a binding warning.

1. Reply to the card and use a real bot mention, for example
   `@运维机器人 先查最近发布和错误日志，暂不重启`. If the message could
   not be linked, start a new group message with the actual incident ID,
   for example `@运维机器人 INC-2026-0123456789 对比上次发布前后的错误率`.
2. Reply to a linked message and mention the bot again to follow up.
   The bot acknowledges receipt. The next diagnosis or decision card goes to
   the configured group. The model receives up to five previous redacted
   rounds, subject to the existing input limits. A prompt supersedes pending
   approvals. It cannot cancel an already dispatched job.
3. Check the proposed action and use the current card to approve or reject
   it. Text saying “批准” is guidance only. A successful approval queues a
   job. Wait for the separate result card before treating the job as complete.
4. A green result requires an explicit healthy result and automatic closure.
   An orange completion message means the action succeeded without independent
   health evidence. Verify the service before declaring recovery.

The triage Worker stores pending and sent feedback in a local SQLite file
beside `AIOPS_TRIAGE_STATE_DB`, with the suffix `.feedback`. Persist this file
across restarts. A notification retry does not execute the job again.
Outside card mode the Worker uses notification-hub for completion messages.
The feedback path covers jobs completed by this Worker. Other executors
and manual closures do not produce these cards.

## Observability

`GET /metrics` exposes counters for incidents received/deduplicated, state
transitions, action reports, AI diagnoses, approvals, callback outcomes,
human takeovers, and workflow trigger outcomes. Logs carry request ids; avoid
placing tokens, callback secrets, or raw payloads in logs. AI input and logs
pass through redaction before upstream calls or persistence.

Useful incident checks:

```bash
curl -fsS http://127.0.0.1:8080/health
curl -fsS -H "Authorization: Bearer $AIOPS_API_TOKEN" \
  "http://127.0.0.1:8080/api/v1/incidents?status=AWAITING_HUMAN"
curl -fsS -H "Authorization: Bearer $AIOPS_API_TOKEN" \
  "http://127.0.0.1:8080/api/v1/audit/events?format=jsonl"
```

## Deployment and rollback guardrails

`deploy/docker-compose.yml` runs only Incident API and PostgreSQL; it requires
`POSTGRES_PASSWORD`, `AIOPS_API_TOKEN`, and `AIOPS_CALLBACK_SECRET` from the
environment/secret manager. StackStorm, OpenClaw, notification-hub and runners
remain separate trust units (see `deploy/stackstorm/README.md`). Do not run
external operational scripts (deploy.sh, init-certbot.sh, ufw-cloudflare.sh,
upgrade-mihomo.sh) or Compose production operations without explicit owner
authorization.

The Compose file runs the image entrypoint directly (which applies idempotent
PostgreSQL migrations and starts Uvicorn), passes the Feishu, outbox,
OpenClaw and callback settings declared in `deploy/.env.example`, and runs the
API with a read-only root filesystem, `/tmp` tmpfs, explicit memory/CPU/PID
limits, JSON log rotation, healthcheck `start_period`, and graceful shutdown.
Keep resource limits aligned with the host capacity; PostgreSQL and the child
Agent Compose example use the same logging/resource-limit pattern.

Stop automatic execution and fall back to manual handling if duplicate
dangerous actions, approval bypass, signature failures, lost incident state,
missing audit events, or runner privilege issues occur. Record the Incident ID,
trigger reason, last safe state and recovery action before resuming.

## Railway Docker deployment (home + lanshi-dev + lab topology)

Owner deployment idea: run **Incident API + PostgreSQL + Dashboard** as the
central control plane on Railway (Docker), while the owner's machines are
`home` (current local workstation), `lanshi-dev` (SSH-accessible host) and
`lab` (SSH-accessible lab host). The Railway image is a control plane only; Action
Wrapper/StackStorm/OpenClaw/notification-hub remain separate trust/deployment
units. `home`, `lanshi-dev` and `lab` push read-only inventory reports, masked secret
scans and heartbeats to Railway over HTTPS; actual host script execution (if
enabled) stays on the controlled runner host (for example `home` with
StackStorm/Wrapper and its untracked `AIOPS_MACHINE_REGISTRY`), never inside
the Railway container.

```text
Railway (Docker: Incident API + PostgreSQL + Dashboard)
        ▲ HTTPS: /machines/{id}/inventory, /heartbeat, /incidents, approvals
        │
   ┌────┴──────────────┬──────────────────┐
 home (local agent,    lanshi-dev (SSH)   lab (SSH)
 optional StackStorm/runner)
```

Deployment steps (owner action; no Railway project/domain or real host
addresses/secrets were supplied, so nothing was deployed):

1. Create a Railway project and add a PostgreSQL service. Add this repository
   as a service from GitHub; root [`railway.json`](../railway.json) selects
   `DOCKERFILE` with `dockerfilePath: deploy/Dockerfile`, health check
   `/health`, `ON_FAILURE` restarts and no start-command override. Do not set a
   custom start command: image CMD is `/app/deploy/entrypoint.sh`, which runs
   idempotent `python -m aiops.infrastructure.persistence.migrate` when the database URL is PostgreSQL,
   sets `AIOPS_SKIP_CREATE_ALL=1`, then execs
   `uvicorn aiops.interfaces.http.main:app --host 0.0.0.0 --port "$PORT"`.
2. Configure Railway service variables from the secret manager (names only;
   never commit values or paste them into logs):
   - `DATABASE_URL=${{Postgres.DATABASE_URL}}` (adjust `Postgres` to the actual
     Railway PostgreSQL service name), or set `AIOPS_DATABASE_URL` to that
     reference. Both `postgres://` and `postgresql://` are normalized to
     `postgresql+psycopg://`; if neither is set the entrypoint falls back to
     local SQLite `/app/data/aiops.db` (not durable on Railway without a
     volume).
   - `AIOPS_API_TOKEN`, `AIOPS_WEBHOOK_TOKEN`, `AIOPS_CALLBACK_SECRET`
     (service/administrator and callback secrets, injected securely).
   - `AIOPS_DASHBOARD_URL=https://<railway-public-domain>/dashboard/`,
     `AIOPS_PROD_SCRIPTS_ENABLED=false`, optional notification-hub/StackStorm/
     OpenClaw URLs and tokens as in the configuration table above.
   - `AIOPS_ADMIN_USERNAME`, `AIOPS_ADMIN_PASSWORD_HASH` (generated with
     `python -m aiops.infrastructure.passwords hash`), optional `AIOPS_ADMIN_DISPLAY_NAME`
     and `AIOPS_SESSION_TTL_SECONDS`; never use a plaintext password variable.
   - Do not set `PORT` manually; Railway injects it and health checks use it.
     Avoid setting `AIOPS_MACHINE_REGISTRY` on Railway unless the referenced
     manifest files are mounted/readable inside the container; register
     machines through the API/Dashboard for central reporting. Uploaded
     `action_catalog` metadata from `aiops-machine-report` lets Dashboard
     `/actions` work centrally without container manifests; keep the execution
     routing registry/scripts on the local runner host.
3. Open the Railway public domain: `/health` should return 200, `/dashboard/`
   should show the administrator login, and `/docs`/`/openapi.json` are
   available. Confirm the idempotent migrations ran in the deploy logs
   (0001–0005). Log in with the configured administrator username and password.
4. Use the Railway `AIOPS_API_TOKEN` service credential for machine/API
   automation only. Register the machines through `POST /api/v1/machines`
   or the Dashboard registration form with IDs `home`, `lanshi-dev` and `lab`, their
   eventual transport metadata/aliases/environment/tags, and no secret values.
   For collaborators, set `machine_scope: ["home"]`, `["lanshi-dev"]` or `["lab"]` on
   operator/viewer users (admin/service tokens stay global; see the roles
   section above). Create API Tokens through `POST /api/v1/users/{id}/tokens`
   with the service token if an API client needs a scoped credential; the
   Dashboard no longer displays or manages those tokens.
5. On each machine, keep the script manifest and inventory policy in an
   untracked local file, install the platform client in a venv, and push to
   Railway (Token via env only):

   ```bash
   export AIOPS_INCIDENT_API_URL="https://<railway-public-domain>"
   export AIOPS_MACHINE_ID="home"   # or lanshi-dev / lab
   # AIOPS_API_TOKEN comes from the local secret manager
   .venv/bin/python -m aiops.infrastructure.machine_report \
     --machine-registry data/machines.yaml \
     --policy data/scripts-inventory-policy.yaml \
     --root ~/scripts --root /usr/local/bin \
     --secret-scan --upload --emit-incidents
   .venv/bin/python -m aiops.workers.machine_heartbeat
   ```

   Schedule report/heartbeat externally (cron/systemd timer, not installed by
   this repo). `home` can additionally run StackStorm/Action Wrapper and the
   SSH runner for `lanshi-dev` / `lab`; those components are not in the Railway
   image. Register canonical `home` (aliases `local`, `localhost`,
   `lanshi-ms-7d99`), `lanshi-dev` and `lab` IDs.

### Local child container agent (`deploy/agent/`)

For the child-container side, each machine can run the same application image
built by `deploy/Dockerfile` with CMD overridden to
`/app/deploy/agent/entrypoint.sh` (execs `python -m aiops.workers.machine_agent`).
The image contains no local scripts/manifests/SSH keys; `deploy/agent/`
provides `docker-compose.example.yml`, `agent.env.example` and `README.md`.

### Docker Hub single image, dual role (`lanshi47/unified-aiops`)

The parent API, child Agent and host-side triage worker share one application
image published to Docker Hub as `lanshi47/unified-aiops` (tags `0.1.0` and
`latest`). The image includes the Node runtime and `[triage]` SDK dependency,
keeps the default parent API entrypoint, and selects other roles with `agent`
or `triage` as the command (or `AIOPS_ROLE=agent|triage`). The triage role
executes `python -m aiops.workers.triage_worker`. Keep the roles in separate
containers: the parent API needs PostgreSQL/network/8080 and service tokens,
the child Agent needs host-specific read-only mounts, a machine-scoped token,
`read_only: true`, `cap_drop: ALL`, and no healthcheck; the triage worker needs
only its existing host-side runtime mounts and dsh-pi profile/binary.

Parent via `docker run` (SQLite demo; use PostgreSQL env in production):

```bash
docker volume create aiops-data
docker run -d --name aiops-api \
  --restart unless-stopped \
  -p 127.0.0.1:8080:8080 \
  --env-file /abs/path/to/data/api.env \
  -e AIOPS_DASHBOARD_URL='http://127.0.0.1:8080/dashboard/' \
  -v aiops-data:/app/data \
  --security-opt no-new-privileges:true \
  lanshi47/unified-aiops:latest
```

The parent env file passed with `--env-file` is an untracked mode-600 file at
the deployment path, containing the parent service `AIOPS_API_TOKEN`, admin
username/password hash and callback secret; never commit it or pass values on
the command line.

For PostgreSQL set `AIOPS_DATABASE_URL=postgresql+psycopg://...` and run the
image on the same network as the database; the parent entrypoint applies
migrations before starting uvicorn. The parent Compose file supports both
local build and Hub pull:

```bash
# local build/tag (AIOPS_IMAGE defaults to lanshi47/unified-aiops:latest)
docker compose -f deploy/docker-compose.yml up -d --build
# published image mode
docker compose -f deploy/docker-compose.yml pull incident-api
docker compose -f deploy/docker-compose.yml up -d --no-build
```

Child Agent via `docker run` (mounts mirror the Compose example; keep all
mounts read-only and never mount the parent `data/` directory or Docker
socket):

```bash
docker run -d --name aiops-agent \
  --restart unless-stopped \
  --user "${AIOPS_AGENT_UID:-1000}:${AIOPS_AGENT_GID:-1000}" \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,size=32m \
  --cap-drop ALL --security-opt no-new-privileges:true --no-healthcheck \
  --env-file /abs/path/to/data/agent.env \
  -e AIOPS_SCRIPT_MANIFEST=/config/scripts-manifest.yaml \
  -e AIOPS_SCRIPT_INVENTORY_POLICY=/config/scripts-inventory-policy.yaml \
  -v /abs/path/to/data/agent-config:/config:ro \
  -v /etc/systemd/system:/etc/systemd/system:ro \
  -v /usr/lib/systemd/system:/usr/lib/systemd/system:ro \
  -v /etc/cron.d:/etc/cron.d:ro \
  -v /home/lanshi/scripts:/home/lanshi/scripts:ro \
  --log-driver json-file --log-opt max-size=10m --log-opt max-file=3 \
  lanshi47/unified-aiops:latest agent
```

Child Compose defaults to the same Hub image (`AIOPS_AGENT_IMAGE`), while
`--build` remains available for local builds:

```bash
docker compose -f deploy/agent/docker-compose.example.yml pull aiops-agent
docker compose -f deploy/agent/docker-compose.example.yml up -d --no-build
```

Triage worker via the same image (recreate only after confirming the existing
host-side mounts/profile and keeping the existing container environment):

```bash
docker pull lanshi47/unified-aiops:0.1.0
docker run -d --name aiops-triage-worker --restart unless-stopped \
  --user 1000:1000 --network host --no-healthcheck \
  --memory 2g --cpus 2 --pids-limit 256 \
  --log-driver json-file --log-opt max-size=10m --log-opt max-file=3 \
  --env-file /abs/path/to/data/aiops-triage-worker.env \
  -v /home/lanshi/.bun:/home/lanshi/.bun:ro \
  -v /mnt/data/Projects/OpenSource/Admin/dsh-pi:/mnt/data/Projects/OpenSource/Admin/dsh-pi:ro \
  lanshi47/unified-aiops:0.1.0 triage
```

Keep `AIOPS_API_TOKEN` in that env file set to the parent service token; the
worker's card thread binding uses the same token and requires `service_token`
authentication.

```bash
# On home/lanshi-dev/lab: create the untracked local env file (never commit it) and
# an isolated config directory containing only manifest/policy (never mount
# data/ with railway-parent.env or other parent secrets).
mkdir -p data/agent-config
cp data/scripts-manifest.yaml data/scripts-inventory-policy.yaml data/agent-config/
cp deploy/agent/agent.env.example data/agent.env
chmod 600 data/agent.env data/agent-config/*
# Edit data/agent.env with local machine id, Railway URL, token, and
# /config paths; add every manifest root as a read-only bind mount in a local
# copy of the compose file (example shows the pattern). The example uses
# restart: unless-stopped, disables the parent image's HTTP healthcheck, and
# configures json-file log rotation (max-size 10m, max-file 3).
docker compose -f deploy/agent/docker-compose.example.yml config
# one-shot smoke test (optional): override command with --once
docker compose -f deploy/agent/docker-compose.example.yml run --rm aiops-agent /app/deploy/agent/entrypoint.sh --once
# persistent daemon: starts report+heartbeat immediately, then periodic cycles
docker compose -f deploy/agent/docker-compose.example.yml up -d
docker logs --tail 50 <agent-container>
```

The child agent mounts `/config` (isolated directory containing only manifest,
policy, machine registry) read-only, plus systemd/cron directories and all manifest
`roots` read-only at the same absolute paths, so inventory paths and SHA-256
checks match host paths. It runs with `read_only: true`, `tmpfs /tmp`,
`cap_drop: ALL`, `no-new-privileges`, no Docker socket, and no privileged mode.
The parent image's HTTP `/health` check is disabled for the agent container
(the loop has no HTTP listener); JSON log rotation caps `docker logs` growth.
Token comes only from the local `env_file` (`AIOPS_API_TOKEN`); events on
stdout are sanitized JSON (`report`, `heartbeat`, `report_error`,
`heartbeat_error`) with aggregate counts, snapshot id, change summary and
Incident dedup counts — no token, script contents, findings or argv.
`--once` runs one report cycle then one heartbeat cycle and exits non-zero if
either request fails; daemon mode runs the initial report + heartbeat, then
heartbeats at `AIOPS_AGENT_HEARTBEAT_INTERVAL_SECONDS` (default 120) and reports
at `AIOPS_AGENT_REPORT_INTERVAL_SECONDS` (default 1800), stopping cleanly on
SIGTERM/SIGINT. `AIOPS_PROD_SCRIPTS_ENABLED=false` and the container boundary
keep all script execution/approval local and separate.

The image keeps a copy-based Python venv at `/app/.venv` (PATH priority) so
bind-mounting host script roots such as `/usr/local/bin` read-only does not
hide the container's Python interpreter. The compose example runs as
`${AIOPS_AGENT_UID:-1000}:${AIOPS_AGENT_GID:-1000}` to match host file
permissions, and mounts `${HOME}/.config/systemd/user` read-only alongside the
system-level unit/cron directories. If systemd/cron units reference files
outside the manifest `roots`, mount those paths read-only too (without
shadowing `/app`, `/usr/bin` or `/usr/lib`) so runtime classifications match
the host.

Use a least-privilege agent user instead of the Railway service token on the
machine: create an `operator` user with `machine_scope: ["home"]` (or
`["lanshi-dev"]` / `["lab"]`) via `POST /api/v1/users` and create its token via
`POST /api/v1/users/{user_id}/tokens` using the parent service token, then put
only that user token and the Railway URL into the local untracked
`data/agent.env` (mode 600). The service token stays for parent administration;
the scoped agent token can access only its machine/report/heartbeat/Incidents
and receives `403 FORBIDDEN` for other machines, users, or scoped resources.
Each machine gets its own scoped agent token (for example `home-agent`,
`lanshi-dev-agent`, `lab-agent`); verify that it can read only its own machine
and receives `403 FORBIDDEN` for other machines and `/users`.

`deploy/entrypoint.sh` can be tested without starting a server by placing
logging `python`/`uvicorn` shims on `PATH` (`tests/test_railway_deploy.py`
does this): PostgreSQL URLs run migrate then uvicorn on the injected `$PORT`;
SQLite URLs skip migrate; `DATABASE_URL` is accepted when
`AIOPS_DATABASE_URL` is unset. `docker compose -f deploy/docker-compose.yml
config` validates the local Compose path (the incident-api service has no
duplicate `command` override). The API service uses `read_only: true` with a
writable `/app/data` volume and `/tmp` tmpfs; rebuild/recreate local, Hub and
Railway containers after changing the image or env file. Real hostnames, SSH
accounts and secret references remain deployment inputs and are not committed.

Deployment note for CLI-created services: `railway add --service aiops-api`
followed by `railway up` did not automatically apply the repository
`railway.json` build/deploy settings (Railway selected Railpack and failed
with no start command). Set the service instance build/deploy settings
explicitly before deploying — `dockerfilePath=deploy/Dockerfile`,
`healthcheckPath=/health`, `healthcheckTimeout=30`,
`restartPolicyType=ON_FAILURE`, `restartPolicyMaxRetries=5` — using Railway
API/IaC; the current deployment was verified with `railway up --service
aiops-api`, `Applied 4 migration file(s)`, public `/health` (`database: ok`),
`/dashboard/`, `/openapi.json`, and service-token admin auth. Keep
`railway.json` for repository/Config-as-Code deployments; Railway CLI warns
that Config as Code is deprecated in favor of the .railway/railway.ts IaC
authoring file.
