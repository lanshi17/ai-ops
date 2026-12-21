#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import sys
from typing import Any


def load_params() -> dict[str, Any]:
    raw = os.environ.get("ST2_ACTION_PARAMETERS")
    if raw:
        value = json.loads(raw)
        return value if isinstance(value, dict) else {"payload": value}
    if not sys.stdin.isatty():
        text = sys.stdin.read()
        if text.strip():
            value = json.loads(text)
            return value if isinstance(value, dict) else {"payload": value}
    for argument in reversed(sys.argv[1:]):
        if argument.strip().startswith("{"):
            value = json.loads(argument)
            return value if isinstance(value, dict) else {"payload": value}
    return {}


def main() -> int:
    params = load_params()
    try:
        from aiops.ai.adapter import OpenClawAdapter
        from aiops.ai.client import OpenClawClient, OpenClawError
        from aiops.config import Settings
        from aiops.errors import ApiError
    except Exception as exc:
        print(json.dumps({"error": {"code": "PACK_DEPENDENCY_MISSING", "message": type(exc).__name__}}))
        return 1
    settings = Settings.from_env()
    context = {
        key: params.get(key, {} if key in {"alert", "metrics", "remediation_result"} else "")
        for key in (
            "incident_id",
            "source",
            "service",
            "target",
            "alert",
            "severity",
            "logs",
            "metrics",
            "remediation_result",
        )
    }
    client = OpenClawClient(
        settings.openclaw_base_url,
        api_key=settings.openclaw_api_key,
        agent_id=settings.openclaw_agent_id,
        responses_path=settings.openclaw_responses_path,
        timeout_seconds=settings.openclaw_timeout_seconds,
        max_response_bytes=settings.openclaw_max_response_bytes,
    )
    adapter = OpenClawAdapter(client, settings=settings)
    try:
        result = adapter.evaluate(context)
    except OpenClawError as exc:
        print(json.dumps({"error": {"code": exc.code, "message": exc.message}}))
        return 5 if exc.code == "AI_TIMEOUT" else 6
    except ApiError as exc:
        print(json.dumps({"error": {"code": exc.code, "message": exc.message}}))
        return 4
    finally:
        client.close()
    api_url = os.environ.get("AIOPS_API_URL")
    api_token = os.environ.get("AIOPS_API_TOKEN")
    if params.get("write_to_api", True) and api_url and api_token:
        try:
            adapter.write_diagnosis(
                result.output["incident_id"],
                result.output,
                api_base_url=api_url,
                api_token=api_token,
            )
        except OpenClawError as exc:
            print(json.dumps({"error": {"code": exc.code, "message": exc.message}}))
            return 6
    print(json.dumps(result.output, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())

