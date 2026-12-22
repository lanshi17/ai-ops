# Local child agent container

The child container runs on each machine (`lanshi-dev`, `lab`, ...) and only
uploads sanitized inventory/snapshots, emits script-audit Incidents, and sends
heartbeats to the Railway parent API. It never executes operational scripts,
health checks, or high-risk Actions. Script files, SSH keys, host manifests,
policies, and local env files stay on the host and are mounted read-only.

## Prepare the local env file

Copy the variable-name template to an untracked local file:

```bash
cp deploy/agent/agent.env.example data/agent.env
chmod 600 data/agent.env
```

Edit `data/agent.env` locally (never commit it):

- `AIOPS_MACHINE_ID`: `lanshi-dev` or `lab`
- `AIOPS_INCIDENT_API_URL`: Railway parent URL, e.g. `https://<domain>`
- `AIOPS_API_TOKEN`: local bearer token matching the parent service/user token
- `AIOPS_SCRIPT_MANIFEST`: `/config/scripts-manifest.yaml`
- `AIOPS_SCRIPT_INVENTORY_POLICY`: `/config/scripts-inventory-policy.yaml`
- optional `AIOPS_MACHINE_REGISTRY`, report/heartbeat intervals and timeout

## Mounts

The example compose file mounts the untracked `data/` directory at `/config`
read-only, plus systemd/cron directories read-only for runtime binding audit.
Add **every** path declared in the local manifest `roots` as a read-only bind
mount using the same absolute path inside and outside the container, for
example:

```yaml
    volumes:
      - /home/lanshi/scripts:/home/lanshi/scripts:ro
      - /usr/local/bin:/usr/local/bin:ro
```

The image contains no local scripts, manifests, secrets, or SSH keys. The
container runs with a read-only root filesystem, `/tmp` tmpfs, all capabilities
dropped, and `no-new-privileges`; it does not mount the Docker socket and does
not enable privileged mode.

## Run and verify

```bash
# Validate rendered compose configuration (does not start a container).
docker compose -f deploy/agent/docker-compose.example.yml config

# Run one report + heartbeat cycle (useful for local verification).
docker compose -f deploy/agent/docker-compose.example.yml run --rm aiops-agent --once

# Start the long-running agent loop (report every 30 min, heartbeat every 2 min).
docker compose -f deploy/agent/docker-compose.example.yml up -d
docker compose -f deploy/agent/docker-compose.example.yml logs -f aiops-agent
```

Each output line is a single JSON event (`report`, `heartbeat`, or an error
event). Token values are never printed. Exit codes: `0` success, `1` runtime
report/upload/heartbeat error, `2` usage/config error.

For the parent-side Railway/Compose deployment and sensitive-data boundary,
see `docs/operations.md` and `docs/plans/TASK-025-parent-child-container-plan.md`.
