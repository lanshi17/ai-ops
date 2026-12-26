#!/bin/sh
set -eu

exec python -m aiops.workers.machine_agent "$@"
