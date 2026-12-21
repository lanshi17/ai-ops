#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import subprocess
import sys

from _params import load_params


def main() -> int:
    params = load_params()
    payload = {
        key: params.get(key)
        for key in ("incident_id", "action", "target", "params")
    }
    python_bin = os.environ.get("AIOPS_WRAPPER_PYTHON") or sys.executable
    try:
        completed = subprocess.run(
            [python_bin, "-m", "aiops.action_wrapper"],
            input=json.dumps(payload, ensure_ascii=False),
            capture_output=True,
            text=True,
            timeout=float(os.environ.get("AIOPS_WRAPPER_TIMEOUT_SECONDS", "360")),
            check=False,
        )
    except subprocess.TimeoutExpired:
        print(
            json.dumps(
                {
                    "success": False,
                    "incident_id": payload.get("incident_id", ""),
                    "action": payload.get("action", ""),
                    "target": payload.get("target", ""),
                    "result": {},
                    "error": {"code": "TIMEOUT", "message": "Action wrapper process timed out"},
                    "duration_ms": 0,
                },
                ensure_ascii=False,
            )
        )
        return 5
    stdout = completed.stdout.strip()
    if not stdout:
        print(
            json.dumps(
                {
                    "success": False,
                    "incident_id": payload.get("incident_id", ""),
                    "action": payload.get("action", ""),
                    "target": payload.get("target", ""),
                    "result": {},
                    "error": {"code": "EXECUTION_FAILED", "message": "Action wrapper produced no output"},
                    "duration_ms": 0,
                },
                ensure_ascii=False,
            )
        )
        return 6
    try:
        parsed = json.loads(stdout.splitlines()[-1])
    except ValueError:
        print(
            json.dumps(
                {
                    "success": False,
                    "incident_id": payload.get("incident_id", ""),
                    "action": payload.get("action", ""),
                    "target": payload.get("target", ""),
                    "result": {},
                    "error": {"code": "EXECUTION_FAILED", "message": "Action wrapper returned invalid JSON"},
                    "duration_ms": 0,
                },
                ensure_ascii=False,
            )
        )
        return 6
    print(json.dumps(parsed, ensure_ascii=False))
    return int(completed.returncode)


if __name__ == "__main__":
    sys.exit(main())

