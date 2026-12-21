"""Contract samples used by compatibility tests and documentation."""

from __future__ import annotations

SAMPLE_WRAPPER_OUTPUT = {
    "success": True,
    "incident_id": "INC-2026-000001",
    "action": "service.restart",
    "target": "host-or-workload",
    "result": {"health_check": {"healthy": True}},
    "error": None,
    "duration_ms": 1200,
}

SAMPLE_AI_OUTPUT = {
    "incident_id": "INC-2026-000001",
    "diagnosis": "summary",
    "confidence": 0.82,
    "recommendation": "recommended next step",
    "proposed_action": "service.restart",
    "risk_level": "medium",
    "require_human": True,
    "evidence": [{"kind": "log", "ref": "redacted-ref"}],
    "reasoning_summary": "short summary",
}

SAMPLE_CALLBACK_INPUT = {
    "incident_id": "INC-2026-000001",
    "action_id": "approval-action-id",
    "decision": "approve",
    "approved_action": "service.restart",
    "approved_params_hash": "sha256:" + "a" * 64,
    "operator": "human-id",
    "occurred_at": "2026-12-21T07:10:00Z",
}

