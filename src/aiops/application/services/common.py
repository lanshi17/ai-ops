"""Shared imports, constants and helpers for IncidentService domain mixins."""

from __future__ import annotations

import hashlib
import logging
import secrets
import uuid
from datetime import datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from aiops.infrastructure.execution.action_wrapper.registry import ActionRegistry, build_default_registry
from aiops.infrastructure.integrations.ai.policy import PolicyResult, review_ai_output
from aiops.infrastructure.integrations.approvals.callback import CallbackEnvelope
from aiops.infrastructure.config import Settings
from aiops.domain.errors import ApiError
from aiops.application.jobs import JobService
from aiops.application.machines import MachineService
from aiops.application.metrics import Metrics
from aiops.infrastructure.persistence.models import CallbackDelivery, IdempotencyRecord, Incident, IncidentApproval, IncidentEvent, Job, Machine, MaintenanceWindow
from aiops.application.runbook import match_runbook_rule, load_runbook_rules, safe_rule_error, validate_runbook_action
from aiops.contracts.schemas import AckRequest, ApprovalCreateRequest, ApproveRequest, BindNotificationActionRequest, ExecutionReport, HealthCheckReport, IncidentCreate, RejectRequest, ResolveRequest, TriageGuidanceRequest, TransitionRequest
from aiops.infrastructure.security import as_utc, canonical_json, isoformat_z, normalize_params_hash, params_hash, redact_data, redact_text, utcnow
from aiops.domain.state_machine import AI_ANALYZING, AWAITING_HUMAN, CLOSED, ESCALATED, FAILED, RECEIVED, REMEDIATING, SUPPRESSED, VERIFYING, is_terminal, validate_transition

UNBOUND_PARAMS_HASH = "sha256:unbound"
DEFAULT_APPROVAL_TTL = timedelta(minutes=15)
ACTIVE_INCIDENT_STATUSES = tuple(
    status for status in (
        RECEIVED,
        REMEDIATING,
        VERIFYING,
        AI_ANALYZING,
        AWAITING_HUMAN,
        ESCALATED,
        FAILED,
    )
)
logger = logging.getLogger("aiops.service")

STAGE_BY_STATUS = {
    RECEIVED: "intake",
    REMEDIATING: "remediation",
    VERIFYING: "verification",
    AI_ANALYZING: "ai",
    AWAITING_HUMAN: "approval",
    CLOSED: "resolution",
    ESCALATED: "escalation",
    FAILED: "failure",
    SUPPRESSED: "suppression",
}


def _json_safe(value: Any) -> Any:
    if isinstance(value, datetime):
        return isoformat_z(value)
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    return value


