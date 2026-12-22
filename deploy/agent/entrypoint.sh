#!/bin/sh
set -eu

exec python -m aiops.machine_agent "$@"
