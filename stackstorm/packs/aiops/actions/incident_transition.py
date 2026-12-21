#!/usr/bin/env python3
from __future__ import annotations

import json
import sys

from _client import ApiClientError, IncidentApiClient, quote_path
from _params import load_params


def main() -> int:
    params = load_params()
    incident_id = str(params.get("incident_id") or "")
    if not incident_id:
        print(json.dumps({"error": {"code": "VALIDATION_ERROR", "message": "incident_id is required"}}))
        return 1
    allowed = {
        "target_status",
        "operator",
        "request_id",
        "details",
        "event_type",
        "approval_id",
        "proposed_action",
        "approved_params_hash",
        "approved_params",
        "approval_expires_at",
        "reason",
    }
    body = {key: value for key, value in params.items() if key in allowed and value is not None}
    try:
        result = IncidentApiClient().post(
            f"/api/v1/incidents/{quote_path(incident_id)}/transition", body
        )
        print(json.dumps(result, ensure_ascii=False))
        return 0
    except ApiClientError as exc:
        print(json.dumps({"error": {"code": exc.code, "message": str(exc)}}, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    sys.exit(main())

