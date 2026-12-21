#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import sys

from _client import ApiClientError, IncidentApiClient
from _params import load_params


def main() -> int:
    params = load_params()
    source = str(params.get("source") or "").strip().lower()
    payload = params.get("payload")
    if not source or payload is None:
        print(json.dumps({"error": {"code": "VALIDATION_ERROR", "message": "source and payload are required"}}))
        return 1
    try:
        try:
            from aiops.ingest import normalize_webhook
        except Exception:
            normalize_webhook = None
        client = IncidentApiClient()
        if normalize_webhook is None:
            # Fallback to the Incident API webhook endpoint when the Python
            # package is not on this action's PYTHONPATH.
            token = os.environ.get("AIOPS_WEBHOOK_TOKEN") or os.environ.get("AIOPS_API_TOKEN") or ""
            result = client.post(
                f"/api/v1/webhooks/{source}",
                payload,
                headers={"X-AIOPS-Webhook-Token": token},
            )
            print(json.dumps(result, ensure_ascii=False))
            return 0
        events = normalize_webhook(source, payload)
        incidents = []
        created = 0
        deduplicated = 0
        for event in events:
            body = event.model_dump(mode="json")
            status, result = client.request("POST", "/api/v1/incidents", body)
            incidents.append(result)
            if status == 201:
                created += 1
            else:
                deduplicated += 1
        print(
            json.dumps(
                {
                    "source": source,
                    "normalized": len(events),
                    "created": created,
                    "deduplicated": deduplicated,
                    "incidents": incidents,
                },
                ensure_ascii=False,
            )
        )
        return 0
    except ApiClientError as exc:
        print(json.dumps({"error": {"code": exc.code, "message": str(exc)}}, ensure_ascii=False))
        return 1
    except Exception as exc:
        print(
            json.dumps(
                {"error": {"code": "INGEST_ERROR", "message": type(exc).__name__ + ": " + str(exc)[:300]}},
                ensure_ascii=False,
            )
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())

