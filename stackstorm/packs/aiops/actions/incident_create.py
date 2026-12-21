#!/usr/bin/env python3
from __future__ import annotations

import json
import sys

from _client import ApiClientError, IncidentApiClient
from _params import load_params


def main() -> int:
    params = load_params()
    try:
        if isinstance(params.get("payload"), dict):
            body = params["payload"]
        else:
            body = {
                key: params[key]
                for key in (
                    "source",
                    "service",
                    "target",
                    "severity",
                    "fingerprint",
                    "alert",
                    "occurred_at",
                )
                if key in params
            }
        result = IncidentApiClient().post("/api/v1/incidents", body)
        print(json.dumps(result, ensure_ascii=False))
        return 0
    except ApiClientError as exc:
        print(json.dumps({"error": {"code": exc.code, "message": str(exc)}}, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    sys.exit(main())

