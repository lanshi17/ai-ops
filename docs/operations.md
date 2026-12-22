# Operations guide — Unified AIOps Platform

Scope: local development, first-phase deployment and drill procedures for the
platform code in this repository. `SPEC-001`, the implementation architecture
docs and ADR-001 are marked `approved` by repository owner instruction
(2026-12-21); procedures that touch production hosts, containers, firewalls,
certificates or secret stores still require explicit authorization under
`AGENTS.md`.

## Components and boundaries

| Unit | Path / dependency | Responsibility |
| --- | --- | --- |
| Incident API | `src/aiops/api.py`, `src/aiops/service.py` | Incident state, dedup, timeline, approvals, audit, callbacks |
| Action Wrapper | `src/aiops/action_wrapper/` | Contract JSON, registry, idempotency, existing script wrappers |
| Execution runners | `src/aiops/runners/` | Allowlisted Linux/Local/SSH, Docker, Kubernetes operations |
| OpenClaw adapter | `src/aiops/ai/` | Redacted context, OpenResponses call, schema and local risk policy |
| Approval integration | `src/aiops/approvals/` | notification-hub payload, callback normalization |
| StackStorm packs | `stackstorm/packs/aiops`, `stackstorm/packs/ops_ai` | Rules, actions and Orquesta workflows |
| Dashboard | `dashboard/`, served at `/dashboard/` | Read-only incident center, approval cards, audit view |
| PostgreSQL migration | `migrations/postgres/0001_initial.sql` | Incident/event/approval/idempotency/callback tables |
| Compose | `deploy/docker-compose.yml` | Incident API + PostgreSQL only; other units are separate |

The notification-hub service is an external deployment unit; integrate through its
`/notify` and signed callback HTTP API. Its code is not part of this repository.

## Configuration (names only)

Inject values from the deployment secret manager. Never commit real values or
read `linxi-chat-secrets.env` / `notification-callback-secret.txt` into logs or
evidence.

| Variable | Consumer | Notes |
| --- | --- | --- |
| `AIOPS_DATABASE_URL` | Incident API, migration | `postgresql+psycopg://...` in deployment; SQLite allowed for local tests |
| `AIOPS_API_TOKEN` | Incident API / StackStorm actions | Independent service bearer token |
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
| `AIOPS_SCRIPT_ROOTS` | Script inventory CLI | Comma-separated default scan roots when `--root` is not supplied |
| `AIOPS_SCRIPT_INVENTORY_POLICY` | Script inventory CLI | Optional YAML exclusion policy (`--policy` overrides it); matched non-managed scripts are reported as `ignored` with category/reason instead of `unmanaged` |
| `AIOPS_STACKSTORM_RECOVERY_WEBHOOK_URL` | Approval recovery trigger | StackStorm `aiops/approval-recovery` webhook |
| `AIOPS_NOTIFICATION_HUB_URL` / `AIOPS_NOTIFICATION_HUB_TOKEN` | Notification actions | Existing notification-hub `/notify` API |
| `AIOPS_NOTIFICATION_CHANNEL` / `AIOPS_DASHBOARD_URL` | Notification template | Channel and handling link |
| `AIOPS_OPENCLAW_BASE_URL` / `AIOPS_OPENCLAW_API_KEY` | OpenClaw adapter | Separate `ops-agent` credentials; never model-controlled |
| `AIOPS_OPENCLAW_AGENT_ID` / `AIOPS_OPENCLAW_RESPONSES_PATH` | OpenClaw adapter | Default `ops-agent` and `/v1/responses`; verify against deployed version |
| `AIOPS_OPENCLAW_TIMEOUT_SECONDS` / `AIOPS_OPENCLAW_MAX_RESPONSE_BYTES` | OpenClaw adapter | Bounded call and response |
| `AIOPS_SSH_USER` / `AIOPS_SSH_KEY_PATH` | Linux SSH runner | Secret reference names only, not values |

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

## Database migrations and backup

Apply the idempotent PostgreSQL migration before starting the API:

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

```bash
# Inspect registered Actions, including manifest-managed scripts.
AIOPS_SCRIPT_MANIFEST=data/scripts-manifest.yaml \
AIOPS_ALLOWED_TARGETS=local \
.venv/bin/python -m aiops.action_wrapper --list-actions

# Run a registered read-only Action with the unified JSON contract.
printf '%s\n' '{"incident_id":"INC-2026-REAL0001","action":"network.status","target":"local","params":{}}' |
AIOPS_SCRIPT_MANIFEST=data/scripts-manifest.yaml \
AIOPS_ALLOWED_TARGETS=local \
.venv/bin/python -m aiops.action_wrapper

# Read-only inventory of scattered scripts and manifest integrity check.
.venv/bin/python -m aiops.script_inventory \
  --manifest data/scripts-manifest.yaml \
  --root ~/scripts --root /usr/local/bin \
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
duplicates remain `duplicate` for canonical-copy review. The inventory output
adds `policy`, `policy_rule_count`, `counts.ignored`, `policy_categories`, and
per-script `policy_category` / `policy_reason` fields. Keep the real policy
file under gitignored `data/` and pass `--policy data/scripts-inventory-policy.yaml`
or set `AIOPS_SCRIPT_INVENTORY_POLICY`.

## Notification and callback flow

1. Create a pending approval in Incident API (`/approval-requests` or workflow
   `/transition` to `AWAITING_HUMAN`) bound to action and params hash.
2. Send the notification through `aiops.notify_approval`, which calls the
   existing notification-hub `/notify` with `actions: true`, `callback_url` and
   a bounded TTL, then binds the returned action id through `/approval-actions`.
3. notification-hub signs its callback with
   `HMAC-SHA256(secret, timestamp + "." + rawBody)` in `X-Notify-Signature`.
4. Incident API verifies timestamp window, signature, action id, expiry,
   incident state, action and params hash before approving, rejecting, recording
   takeover, or closing. `confirm` maps to `approve`; `cancel` maps to `reject`.
   Replays return the stored result; conflicting decisions are rejected.

The notification-hub `confirm` link is a one-time capability, not proof of
platform approval by itself; Incident API always re-checks its local binding.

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
