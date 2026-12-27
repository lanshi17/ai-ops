# StackStorm and execution-domain deployment notes

The first-phase Compose file at `deploy/docker-compose.yml` deploys only the
Incident API and PostgreSQL. StackStorm, OpenClaw, notification-hub and runner
hosts are separate deployment/trust units; their exact images and versions
remain subject to ADR-001 owner confirmation.

## Pack registration

Copy or symlink the two packs into the StackStorm packs directory:

- `stackstorm/packs/aiops` — incident actions, rules and Orquesta workflows.
- `stackstorm/packs/ops_ai` — the isolated `ops_ai.openclaw_diagnose` action.

The pack Python actions call the Incident API using `AIOPS_API_URL` and
`AIOPS_API_TOKEN`. `execute_action` invokes `python -m aiops.infrastructure.execution.action_wrapper`
with `AIOPS_WRAPPER_PYTHON`; the platform package and action state database
must be available on the action worker host. Never place tokens in rule or
workflow parameters.

## Webhook receivers

StackStorm's built-in webhook sensor exposes:

| URL path | Rule | Purpose |
| --- | --- | --- |
| `/api/v1/webhooks/alertmanager` | `alertmanager_webhook` | Alertmanager normalized incidents |
| `/api/v1/webhooks/zabbix` | `zabbix_webhook` | Zabbix normalized incidents |
| `/api/v1/webhooks/aiops/approval-recovery` | `approval_recovery` | New workflow after approved callback |

Configure StackStorm's webhook authentication and restrict the API endpoint to
the control network. The Incident API callback endpoint
`/api/v1/callbacks/notification-hub` verifies HMAC signatures from the existing
notification-hub service; verify its `CALLBACK_SIGNING_SECRET` matches
`AIOPS_CALLBACK_SECRET` through the deployment secret manager.

## OpenClaw

Deploy `ops-agent` on a private network with independent credentials and read
only access to the sources required for logs, metrics and history. Set
`AIOPS_OPENCLAW_BASE_URL` and `AIOPS_OPENCLAW_API_KEY` in the secret manager.
The `/v1/responses` path and response shape remain deployment-verification
items from `SPEC-001`; the adapter rejects unknown fields and malformed output.

## Runner isolation

Linux, Docker and Kubernetes runners do not receive arbitrary command strings.
Give each runner its own least-privilege identity and configure only target
allowlists (`AIOPS_LINUX_ALLOWED_HOSTS`, `AIOPS_DOCKER_ALLOWED_CONTAINERS`,
`AIOPS_K8S_ALLOWED_NAMESPACES`). Production side-effect scripts remain governed
by `AGENTS.md` and require explicit authorization before execution.

No command in this directory was executed against a production host as part of
implementation.

## Railway control plane and home / lanshi-dev / lab runners

The owner topology places the Incident API/PostgreSQL/Dashboard control plane
on Railway (Docker via root `railway.json` and `deploy/entrypoint.sh`). StackStorm
and the action worker remain a separate deployment unit, normally on the
controlled `home` host, with the `AIOPS_MACHINE_REGISTRY` local untracked
file routing `home` local manifests and `lanshi-dev` / `lab` SSH manifests. Pack actions
call the Railway Incident API URL (`https://<railway-domain>`) and service
token from the secret manager; no StackStorm/runner secret or host manifest is
baked into the Railway image. `home`, `lanshi-dev` and `lab` may run the
read-only report/secret-scan/heartbeat clients; `lanshi-dev` and `lab` are
optional SSH runner targets. Host addresses,
domain, Railway Postgres service name and SSH key references remain deployment
inputs not committed here.
