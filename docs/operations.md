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
| Incident API | `src/aiops/api.py`, `src/aiops/service.py` | Incident state, dedup, timeline, approvals, audit, callbacks |
| Identity and machines | `src/aiops/identity.py`, `src/aiops/machines.py`, `src/aiops/machine_config.py` | Users/tokens/RBAC, machine registry, heartbeats, inventory reports, platform audit |
| Action Wrapper | `src/aiops/action_wrapper/` | Contract JSON, registry, idempotency, existing script wrappers |
| Execution runners | `src/aiops/runners/` | Allowlisted Linux/Local/SSH, Docker, Kubernetes operations |
| AI diagnosis adapters | `src/aiops/ai/` | Redacted context, OpenResponses or local dsh-pi subprocess, schema and local risk policy |
| Approval integration | `src/aiops/approvals/` | notification-hub payload, callback normalization |
| StackStorm packs | `stackstorm/packs/aiops`, `stackstorm/packs/ops_ai` | Rules, actions and Orquesta workflows |
| Dashboard | `dashboard/`, served at `/dashboard/` | Incident center, machine center/registration, approval cards, audit view |
| PostgreSQL migration | `migrations/postgres/0001_initial.sql`, `0002_multi_user_machines.sql`, `0003_machine_scope.sql` | Incident/event/approval/idempotency/callback plus users/tokens/machine-scope/machines/inventory/platform-audit tables |
| Compose / Railway | `deploy/docker-compose.yml`, `railway.json`, `deploy/entrypoint.sh` | Incident API + PostgreSQL control plane; `lanshi-dev`/`lab` push reports/heartbeats; runners remain separate |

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
| `AIOPS_API_TOKEN` | Incident API / StackStorm actions | Independent service bearer token |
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
| `AIOPS_SCRIPT_INVENTORY_PATH` | Runtime binding audit CLI | Policy-resolved inventory JSON consumed by `aiops-runtime-audit` when `--inventory` is omitted |
| `AIOPS_STACKSTORM_RECOVERY_WEBHOOK_URL` | Approval recovery trigger | StackStorm `aiops/approval-recovery` webhook |
| `AIOPS_NOTIFICATION_HUB_URL` / `AIOPS_NOTIFICATION_HUB_TOKEN` | Notification actions | Existing notification-hub `/notify` API |
| `AIOPS_NOTIFICATION_CHANNEL` / `AIOPS_DASHBOARD_URL` | Notification template | Channel and handling link |
| `AIOPS_NOTIFICATION_ACTIONS_ENABLED` | Notification adapter | Default `true` for rich action/callback hubs; set `false` for the Railway notification-hub generic `/notify` contract (Dashboard link handles approval) |
| `AIOPS_AI_PROVIDER` | Incident API diagnosis event metadata | `openclaw` (default) or `dsh-pi` |
| `AIOPS_DSH_PI_BIN` / `AIOPS_DSH_PI_HOME` | Local dsh-pi AI agent | Binary path (default `dsh-pi`) and optional `HOME` for the dsh-pi profile/credentials service; never stores API keys |
| `AIOPS_DSH_PI_TIMEOUT_SECONDS` / `AIOPS_DSH_PI_MAX_OUTPUT_BYTES` | Local dsh-pi AI agent | Bounded subprocess timeout (default 120s) and output size (65536) |
| `AIOPS_OPENCLAW_BASE_URL` / `AIOPS_OPENCLAW_API_KEY` | OpenClaw adapter | Separate `ops-agent` credentials; never model-controlled |
| `AIOPS_OPENCLAW_AGENT_ID` / `AIOPS_OPENCLAW_RESPONSES_PATH` | OpenClaw adapter | Default `ops-agent` and `/v1/responses`; verify against deployed version |
| `AIOPS_OPENCLAW_TIMEOUT_SECONDS` / `AIOPS_OPENCLAW_MAX_RESPONSE_BYTES` | OpenClaw adapter | Bounded call and response |
| `AIOPS_SSH_USER` / `AIOPS_SSH_KEY_PATH` | Linux SSH runner / remote script fallback | Secret reference names only, not values; per-machine registry can set `ssh_user`, `ssh_port` and `ssh_key_env` (env var name) |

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
AIOPS_CALLBACK_SECRET=local-test-callback-secret \
.venv/bin/uvicorn aiops.main:app --host 127.0.0.1 --port 8080
```

Open `http://127.0.0.1:8080/dashboard/` and enter the token in the dashboard
field (stored only in that tab's `sessionStorage`). API docs are at `/docs`;
health is `/health`; Prometheus text metrics are at `/metrics`.

Optional Dashboard browser E2E coverage starts its own temporary API/SQLite
database, creates a temporary operator token, seeds a synthetic machine report
and Incident, then drives headless Chromium through login, machine detail
(scripts/runtime/masked secrets/notes/actions), script filtering, alert detail,
acknowledge, and manual close (including API-side CLOSED/operator/note/timeline
assertions). It automatically skips when Playwright/Chromium is unavailable:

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

The Dashboard exposes an admin-only “用户与 Token 管理” panel for the same
operations: create/update users (display name, role, active, comma-separated
`machine_scope`) with summary counts, create a user Token via an inline form
with label and optional `expires_at` (plaintext is shown once in the DOM panel
and cleared by “我已保存并清除”, never stored in localStorage or logs/audit),
manage/revoke Tokens with confirmation (including creation/expiry/last-used
columns), and view the latest platform administration audit events from
`/api/v1/audit/platform`. The panel is hidden and its rows/token text are
cleared for operator/viewer sessions; backend RBAC and machine-scope checks
remain authoritative for direct API calls. Store any new Token in the secret
manager immediately after the one-time display.

For a deployed Railway parent, bootstrap the owner account with the local
untracked service token: create an active `admin` user via `POST /api/v1/users`
(empty `machine_scope` = global), then create a user Token via
`POST /api/v1/users/{user_id}/tokens`. Store only the returned user Token and
parent URL in an untracked local env file with mode 600 (never print, commit,
or put it in evidence), and paste that Token into the Dashboard API Token
field. Verify owner access with `/api/v1/auth/whoami` (`role=admin`,
`auth_method=user_token`), `/api/v1/users`, `/api/v1/machines` and the
Dashboard admin panel; keep the service token only for parent administration
and agent provisioning.

Machine routing is described by an untracked schema-version-1 YAML file copied
from [`deploy/machines.example.yaml`](../deploy/machines.example.yaml). Each
machine has a stable `machine_id`, address, `local` or `ssh` transport,
environment/tags/aliases, enable flag, optional SSH reference names, and
its own script manifest. When `AIOPS_MACHINE_REGISTRY` is set, the Incident API
idempotently syncs machine metadata into the database on startup; configure the
same variable on the Wrapper host for execution routing. This example uses
placeholder hosts only — keep real hostnames, manifests, SHA-256 values and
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
  .venv/bin/uvicorn aiops.main:app --host 127.0.0.1 --port 8080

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
owner-approved remediation or disposition. On the current control host the
untracked `data/machines.yaml` registers `lanshi-ms-7d99` (aliases `local`,
`localhost`) with the existing `data/scripts-manifest.yaml`; the real local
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
.venv/bin/python -m aiops.secret_scan \
  --inventory data/machine-scripts-inventory-policy-resolved.json \
  --output data/local-secret-scan.json

.venv/bin/python -m aiops.machine_report \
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
# Inventory rows (120 scanned scripts on the current control host) with filters.
curl -fsS -H "Authorization: Bearer $AIOPS_API_TOKEN" \
  "http://127.0.0.1:8080/api/v1/machines/lanshi-ms-7d99/scripts?limit=200"
curl -fsS -H "Authorization: Bearer $AIOPS_API_TOKEN" \
  "http://127.0.0.1:8080/api/v1/machines/lanshi-ms-7d99/scripts?status=managed&policy_category=&q="

# Registered Action metadata (21 Actions on the current control host) without
# script source or secret values.
curl -fsS -H "Authorization: Bearer $AIOPS_API_TOKEN" \
  "http://127.0.0.1:8080/api/v1/machines/lanshi-ms-7d99/actions"

# Redacted aggregate history of inventory uploads for this machine.
curl -fsS -H "Authorization: Bearer $AIOPS_API_TOKEN" \
  "http://127.0.0.1:8080/api/v1/machines/lanshi-ms-7d99/inventory/history?limit=20"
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
  "http://127.0.0.1:8080/api/v1/machines/lanshi-ms-7d99/inventory/snapshots?limit=20"
curl -fsS -H "Authorization: Bearer $AIOPS_API_TOKEN" \
  "http://127.0.0.1:8080/api/v1/machines/lanshi-ms-7d99/inventory/snapshots/1"
curl -fsS -H "Authorization: Bearer $AIOPS_API_TOKEN" \
  "http://127.0.0.1:8080/api/v1/machines/lanshi-ms-7d99/inventory/diff"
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
button when `machine_id` is present, and for non-terminal Incidents
(`CLOSED`/`SUPPRESSED` hide the controls) buttons for “确认告警” and “人工关闭”.
Acknowledge calls `POST /api/v1/incidents/{id}/ack` with a unique request ID
and optional note; manual close calls `/resolve` with `manual_close=true`, a
required operator-entered disposition note, and the note recorded in both
timeline input and resolution. User tokens use their authenticated username
automatically; the legacy service token prompts for an operator identity. The
Dashboard actions only record human decisions in Incident API — they do not
remediate the host, rotate credentials, or alter scripts/systemd.

For fleet liveness without rescanning scripts, run the lightweight heartbeat
client (it only renews `last_seen_at`/online status; inventory, script counts,
Actions and Incidents remain unchanged). The Token is read from the named
environment variable, never printed:

```bash
AIOPS_MACHINE_ID=host-a AIOPS_INCIDENT_API_URL=http://127.0.0.1:8080 \
  .venv/bin/python -m aiops.machine_heartbeat

# Optional external schedule (documented only; not installed by this repo):
# */2 * * * * cd /opt/aiops && AIOPS_MACHINE_ID=host-a \
#   .venv/bin/python -m aiops.machine_heartbeat >> /var/log/aiops-heartbeat.log 2>&1
```

Exit codes: `0` heartbeat accepted; `1` API rejection/HTTP error (for example
401/404); `2` usage/config/transport error (missing machine ID or token env,
invalid ID, timeout, connection failure). The CLI accepts `--machine-id`,
`--api-url`, `--api-token-env` (default `AIOPS_API_TOKEN`) and
`--request-timeout`. On the current control host a real heartbeat changed
`lanshi-ms-7d99` from `offline` to `online`, updated `last_seen_at`, and left
120 scripts/18 managed/102 ignored/21 Actions/5 script-audit Incidents unchanged
(after the two reviewed `out_of_scope` dispositions).

## Database migrations and backup

Apply the idempotent PostgreSQL migrations (`0001_initial.sql`,
`0002_multi_user_machines.sql`, `0003_machine_scope.sql`,
`0004_machine_inventory_snapshots.sql`) before starting the API:

```bash
python -m aiops.migrate --database-url "$AIOPS_DATABASE_URL"
```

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
.venv/bin/python -m aiops.action_wrapper --list-actions

# Side-effect-free preflight: validates contract fields, target/action
# registration, machine routing, schema and unsafe-value rules; returns
# metadata (risk/requires_human/read_only/timeout/source_script) and
# result.would_execute=false. It never runs handlers/health checks or writes
# idempotency state, and does not replace approval.
printf '%s\n' '{"incident_id":"INC-2026-REAL0001","action":"host.auto_clean.apply","target":"local","params":{}}' |
AIOPS_SCRIPT_MANIFEST=data/scripts-manifest.yaml \
AIOPS_ALLOWED_TARGETS=local \
.venv/bin/python -m aiops.action_wrapper --validate-only

# Run a registered read-only Action with the unified JSON contract.
printf '%s\n' '{"incident_id":"INC-2026-REAL0001","action":"network.status","target":"local","params":{}}' |
AIOPS_SCRIPT_MANIFEST=data/scripts-manifest.yaml \
AIOPS_ALLOWED_TARGETS=local \
.venv/bin/python -m aiops.action_wrapper

# Read-only inventory of scattered scripts and manifest integrity check.
# Uses manifest top-level roots when --root/AIOPS_SCRIPT_ROOTS are absent.
.venv/bin/python -m aiops.script_inventory \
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
.venv/bin/python -m aiops.ai.dsh_pi \
  --incident INC-2026-5718D60403 --no-write --notify

# Optional full write path (only when incident is in AI_ANALYZING):
.venv/bin/python -m aiops.ai.dsh_pi \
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

Stop automatic execution and fall back to manual handling if duplicate
dangerous actions, approval bypass, signature failures, lost incident state,
missing audit events, or runner privilege issues occur. Record the Incident ID,
trigger reason, last safe state and recovery action before resuming.

## Railway Docker deployment (lanshi-dev + lab topology)

Owner deployment idea: run **Incident API + PostgreSQL + Dashboard** as the
central control plane on Railway (Docker), while the owner's machines are
`lanshi-dev` and `lab`. The Railway image is a control plane only; Action
Wrapper/StackStorm/OpenClaw/notification-hub remain separate trust/deployment
units. `lanshi-dev` and `lab` push read-only inventory reports, masked secret
scans and heartbeats to Railway over HTTPS; actual host script execution (if
enabled) stays on the controlled runner host (for example `lanshi-dev` with
StackStorm/Wrapper and its untracked `AIOPS_MACHINE_REGISTRY`), never inside
the Railway container.

```text
Railway (Docker: Incident API + PostgreSQL + Dashboard)
        ▲ HTTPS: /machines/{id}/inventory, /heartbeat, /incidents, approvals
        │
   ┌────┴──────────────┐
lanshi-dev (push CLI,       lab (push CLI; optional SSH runner target)
 optional StackStorm/runner)
```

Deployment steps (owner action; no Railway project/domain or real host
addresses/secrets were supplied, so nothing was deployed):

1. Create a Railway project and add a PostgreSQL service. Add this repository
   as a service from GitHub; root [`railway.json`](../railway.json) selects
   `DOCKERFILE` with `dockerfilePath: deploy/Dockerfile`, health check
   `/health`, `ON_FAILURE` restarts and no start-command override. Do not set a
   custom start command: image CMD is `/app/deploy/entrypoint.sh`, which runs
   idempotent `python -m aiops.migrate` when the database URL is PostgreSQL,
   sets `AIOPS_SKIP_CREATE_ALL=1`, then execs
   `uvicorn aiops.main:app --host 0.0.0.0 --port "$PORT"`.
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
   - Do not set `PORT` manually; Railway injects it and health checks use it.
     Avoid setting `AIOPS_MACHINE_REGISTRY` on Railway unless the referenced
     manifest files are mounted/readable inside the container; register
     machines through the API/Dashboard for central reporting. Uploaded
     `action_catalog` metadata from `aiops-machine-report` lets Dashboard
     `/actions` work centrally without container manifests; keep the execution
     routing registry/scripts on the local runner host.
3. Open the Railway public domain: `/health` should return 200, `/dashboard/`
   should show the Dashboard, and `/docs`/`/openapi.json` are available. Confirm
   the idempotent migrations ran in the deploy logs (0001–0004).
4. Create the owner admin user and API Token through `POST /api/v1/users` and
   `POST /api/v1/users/{id}/tokens` using the Railway `AIOPS_API_TOKEN` (the
   plaintext user token is shown once; store it in the secret manager). Then
   register the two machines through `POST /api/v1/machines` or the Dashboard
   registration form with IDs `lanshi-dev` and `lab`, their eventual transport
   metadata/aliases/environment/tags, and no secret values. For collaborators,
   set `machine_scope: ["lanshi-dev"]` or `["lab"]` on operator/viewer users
   (admin/service tokens stay global; see the roles section above).
5. On each machine, keep the script manifest and inventory policy in an
   untracked local file, install the platform client in a venv, and push to
   Railway (Token via env only):

   ```bash
   export AIOPS_INCIDENT_API_URL="https://<railway-public-domain>"
   export AIOPS_MACHINE_ID="lanshi-dev"   # or lab
   # AIOPS_API_TOKEN comes from the local secret manager
   .venv/bin/python -m aiops.machine_report \
     --machine-registry data/machines.yaml \
     --policy data/scripts-inventory-policy.yaml \
     --root ~/scripts --root /usr/local/bin \
     --secret-scan --upload --emit-incidents
   .venv/bin/python -m aiops.machine_heartbeat
   ```

   Schedule report/heartbeat externally (cron/systemd timer, not installed by
   this repo). `lanshi-dev` can additionally run StackStorm/Action Wrapper and
   the SSH runner for `lab`; those components are not in the Railway image.
   The current local test DB still records `lanshi-ms-7d99` (alias
   `lanshi-dev`); a fresh Railway database should register the canonical
   `lanshi-dev` and `lab` IDs.

### Local child container agent (`deploy/agent/`)

For the child-container side, each machine can run the same application image
built by `deploy/Dockerfile` with CMD overridden to
`/app/deploy/agent/entrypoint.sh` (execs `python -m aiops.machine_agent`).
The image contains no local scripts/manifests/SSH keys; `deploy/agent/`
provides `docker-compose.example.yml`, `agent.env.example` and `README.md`.

```bash
# On lanshi-dev/lab: create the untracked local env file (never commit it) and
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
machine: create an `operator` user with `machine_scope: ["lanshi-dev"]` (or
`["lab"]`) via `POST /api/v1/users` and create its token via
`POST /api/v1/users/{user_id}/tokens` using the parent service token, then put
only that user token and the Railway URL into the local untracked
`data/agent.env` (mode 600). The service token stays for parent administration;
the scoped agent token can access only its machine/report/heartbeat/Incidents
and receives `403 FORBIDDEN` for other machines, users, or scoped resources.
On `lanshi-dev`, the scoped `lanshi-dev-agent` token was verified against the
Railway parent: first `--once` uploaded snapshot 1 and created 5 script-audit
Incidents; a second cycle uploaded snapshot 2 with diff 1→2 unchanged and
Incident dedup 5, while `/machines/lab` and `/users` returned 403.

`deploy/entrypoint.sh` can be tested without starting a server by placing
logging `python`/`uvicorn` shims on `PATH` (`tests/test_railway_deploy.py`
does this): PostgreSQL URLs run migrate then uvicorn on the injected `$PORT`;
SQLite URLs skip migrate; `DATABASE_URL` is accepted when
`AIOPS_DATABASE_URL` is unset. `docker compose -f deploy/docker-compose.yml
config` validates the existing local Compose path. A real
`railway up`/GitHub deployment and real `lanshi-dev`/`lab` addresses remain
owner deployment actions.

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
