# Local child agent container

The child container runs on each machine (`home`, `lanshi-dev`, `lab`, ...) and only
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

- `AIOPS_MACHINE_ID`: `home`, `lanshi-dev` or `lab`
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
not enable privileged mode. The example disables the image's inherited HTTP
`/health` check (the agent loop has no HTTP listener) and configures JSON log
rotation (`10m`, 3 files) for long-running daemon mode.

Keep the child config directory separate from parent secrets:
`data/agent.env` holds only the child machine ID/URL/scoped token, and
`data/agent-config/` holds only `scripts-manifest.yaml` and
`scripts-inventory-policy.yaml`; that isolated directory is mounted at
`/config:ro`. Never mount a directory containing `railway-parent.env` or other
parent tokens into the child container.

For persistent operation, set `restart: unless-stopped`, omit `--once`, run
`docker compose ... up -d`, and inspect sanitized JSON events with
`docker logs --tail 50 <container>`. Heartbeats continue every
`AIOPS_AGENT_HEARTBEAT_INTERVAL_SECONDS` (default 120) and reports every
`AIOPS_AGENT_REPORT_INTERVAL_SECONDS` (default 1800); script execution remains
local and out of scope.

The example runs as numeric user `${AIOPS_AGENT_UID:-1000}:${AIOPS_AGENT_GID:-1000}`
so host-local `0600`/`0700` script directories can be read while root-owned
`0600` files still report PermissionError. Set `AIOPS_AGENT_UID`/`AIOPS_AGENT_GID`
in the shell (or compose `.env`) to match the host user if different. The image
puts a copy-based Python venv at `/app/.venv` and PATH resolves that first, so
mounting host `/usr/local/bin`, `/opt`, `/srv` or `/home` roots read-only does
not hide the agent's Python interpreter.

The `${HOME}/.config/systemd/user` read-only mount is optional; remove it if
the host has no user systemd unit directory.

If systemd/cron units reference files outside the manifest `roots` (for example
a symlink target or a tool path), add those paths read-only as well so runtime
audit classifications match the host; do not mount a broad `/opt` or `/usr`
over the image if it would shadow `/app`, `/usr/bin`, or `/usr/lib`.

## Run and verify

### Published image (single image, dual role)

The parent, child and triage-worker roles use the same Docker Hub image
`lanshi47/unified-aiops` (default tag `latest`, release tag `0.1.0`). The
parent API runs the default entrypoint; the child Agent selects the agent role
with `agent` as the command (or `AIOPS_ROLE=agent`); the triage worker selects
`triage` (or `AIOPS_ROLE=triage`). Keep the Agent as its own read-only container
with the mounts described above; do not mount the parent data directory or
Docker socket.

```bash
# Run one Agent report + heartbeat cycle from Docker Hub; add the manifest
# roots/systemd/cron mounts read-only exactly as in the Compose example.
docker run --rm \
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
  lanshi47/unified-aiops:latest agent --once
```

For Compose, `AIOPS_AGENT_IMAGE` overrides the default Hub image; pull and run
without building when deploying the published image:

```bash
docker compose -f deploy/agent/docker-compose.example.yml pull aiops-agent
docker compose -f deploy/agent/docker-compose.example.yml up -d --no-build
```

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
