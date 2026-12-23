#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import sys

from _client import ApiClientError, IncidentApiClient, quote_path
from _params import load_params


def main() -> int:
    params = load_params()
    incident_id = str(params.get("incident_id") or "")
    approval_id = str(params.get("approval_id") or "")
    if not incident_id or not approval_id:
        print(json.dumps({"error": {"code": "VALIDATION_ERROR", "message": "incident_id and approval_id are required"}}))
        return 1
    try:
        from aiops.approvals.notification import NotificationAdapter, NotificationHubClient
        from aiops.config import Settings
    except Exception as exc:
        print(json.dumps({"error": {"code": "PACK_DEPENDENCY_MISSING", "message": type(exc).__name__}}))
        return 1
    client = IncidentApiClient()
    try:
        incident = client.get(f"/api/v1/incidents/{quote_path(incident_id)}")
        approvals = client.get(f"/api/v1/incidents/{quote_path(incident_id)}/approvals")
        approval = next(
            (item for item in approvals.get("approvals", []) if item.get("approval_id") == approval_id),
            None,
        )
        if approval is None:
            print(json.dumps({"error": {"code": "NOT_FOUND", "message": "approval not found"}}))
            return 1
        settings = Settings.from_env()
        hub = NotificationHubClient(
            settings.notification_hub_url,
            settings.notification_hub_token or os.environ.get("NOTIFY_TOKEN"),
        )
        adapter = NotificationAdapter(
            hub,
            dashboard_url=settings.dashboard_url,
            default_channel=settings.notification_channel,
            callback_url=params.get("callback_url")
            or os.environ.get("AIOPS_NOTIFICATION_CALLBACK_URL"),
            actions_enabled=settings.notification_actions_enabled,
        )
        try:
            notification = adapter.send_approval(
                incident,
                approval,
                callback_url=params.get("callback_url"),
                channel=params.get("channel"),
                action_ttl_seconds=int(params.get("action_ttl_seconds", 3600)),
                remediation_result=params.get("remediation_result"),
            )
        finally:
            hub.close()
        action_id = (notification.get("action") or {}).get("id")
        binding = None
        if action_id:
            binding = client.post(
                f"/api/v1/incidents/{quote_path(incident_id)}/approval-actions",
                {"approval_id": approval_id, "notification_action_id": action_id},
            )
        print(
            json.dumps(
                {"notification": notification, "binding": binding}, ensure_ascii=False
            )
        )
        return 0
    except ApiClientError as exc:
        print(json.dumps({"error": {"code": exc.code, "message": str(exc)}}, ensure_ascii=False))
        return 1
    except Exception as exc:
        print(json.dumps({"error": {"code": "NOTIFICATION_FAILED", "message": type(exc).__name__ + ": " + str(exc)[:200]}}, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    sys.exit(main())
