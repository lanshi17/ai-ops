#!/usr/bin/env python3
from __future__ import annotations

import json
import sys

from _client import ApiClientError, IncidentApiClient, quote_path
from _params import load_params


def main() -> int:
    params = load_params()
    incident_id = str(params.get("incident_id") or "")
    allowed = {
        "request_id",
        "action",
        "target",
        "success",
        "exit_code",
        "result",
        "error",
        "duration_ms",
        "operator",
    }
    body = {key: params[key] for key in allowed if key in params}
    try:
        result = IncidentApiClient().post(
            f"/api/v1/incidents/{quote_path(incident_id)}/execution", body
        )
        print(json.dumps(result, ensure_ascii=False))
        return 0
    except ApiClientError as exc:
        print(json.dumps({"error": {"code": exc.code, "message": str(exc)}}, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    sys.exit(main())

