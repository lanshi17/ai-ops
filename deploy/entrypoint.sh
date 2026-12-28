#!/bin/sh
set -eu

ROLE="${AIOPS_ROLE:-api}"
if [ "${1:-}" = "agent" ]; then
  ROLE=agent
  shift
elif [ "${1:-}" = "/app/deploy/agent/entrypoint.sh" ]; then
  ROLE=agent
  shift
elif [ "${1:-}" = "triage" ]; then
  ROLE=triage
  shift
elif [ "${1:-}" = "monitor" ]; then
  ROLE=monitor
  shift
elif [ "${1:-}" = "api" ]; then
  ROLE=api
  shift
elif [ "${1:-}" = "/app/deploy/entrypoint.sh" ]; then
  ROLE=api
  shift
fi

case "$ROLE" in
  agent|AGENT)
    if [ -x /app/deploy/agent/entrypoint.sh ]; then
      exec /app/deploy/agent/entrypoint.sh "$@"
    fi
    exec python -m aiops.workers.machine_agent "$@"
    ;;
  triage|TRIAGE)
    for candidate in "${BUN_INSTALL:-${HOME:-/root}/.bun}/bin" "${HOME:-/root}/.bun/bin" /root/.bun/bin; do
      if [ -d "$candidate" ]; then
        case ":${PATH}:" in
          *":${candidate}:"*) ;;
          *) PATH="${candidate}:${PATH}" ;;
        esac
      fi
    done
    export PATH
    exec python -m aiops.workers.triage_worker "$@"
    ;;
  monitor|MONITOR)
    exec python -m aiops.workers.monitoring_collector "$@"
    ;;
  api|API)
    ;;
  *)
    echo "AIOPS_ROLE must be 'api', 'agent', 'triage' or 'monitor' (got: $ROLE)" >&2
    exit 2
    ;;
esac

if [ -z "${AIOPS_DATABASE_URL:-}" ]; then
  if [ -n "${DATABASE_URL:-}" ]; then
    export AIOPS_DATABASE_URL="$DATABASE_URL"
  else
    export AIOPS_DATABASE_URL="sqlite:////app/data/aiops.db"
  fi
fi

case "$AIOPS_DATABASE_URL" in
  postgres://*|postgresql://*|postgresql+psycopg://*)
    python -m aiops.infrastructure.persistence.migrate --database-url "$AIOPS_DATABASE_URL"
    export AIOPS_SKIP_CREATE_ALL=1
    ;;
esac

exec uvicorn aiops.interfaces.http.main:app --host 0.0.0.0 --port "${PORT:-8080}"
