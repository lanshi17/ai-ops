#!/bin/sh
set -eu

if [ -z "${AIOPS_DATABASE_URL:-}" ]; then
  if [ -n "${DATABASE_URL:-}" ]; then
    export AIOPS_DATABASE_URL="$DATABASE_URL"
  else
    export AIOPS_DATABASE_URL="sqlite:////app/data/aiops.db"
  fi
fi

case "$AIOPS_DATABASE_URL" in
  postgres://*|postgresql://*|postgresql+psycopg://*)
    python -m aiops.migrate --database-url "$AIOPS_DATABASE_URL"
    export AIOPS_SKIP_CREATE_ALL=1
    ;;
esac

exec uvicorn aiops.main:app --host 0.0.0.0 --port "${PORT:-8080}"
