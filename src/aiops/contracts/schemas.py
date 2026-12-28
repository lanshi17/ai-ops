"""Pydantic request models for the Incident API (contract v1)."""

from __future__ import annotations

import json
from datetime import date, datetime
import math
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from aiops.domain.time import as_utc, parse_datetime

ALLOWED_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info", "warning"})
ALLOWED_SOURCE_RE = r"^[a-z][a-z0-9_.-]{0,63}$"


def _reject_control_chars(value: str, field_name: str) -> str:
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError(f"{field_name} must not contain control characters")
    return value


def _strip_nonempty(value: str, field_name: str) -> str:
    text = _reject_control_chars(value.strip(), field_name)
    if not text:
        raise ValueError(f"{field_name} must not be empty")
    return text


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class IncidentCreate(StrictModel):
    source: str = Field(min_length=1, max_length=64)
    service: str = Field(min_length=1, max_length=256)
    target: str = Field(min_length=1, max_length=256)
    severity: str = Field(min_length=1, max_length=32)
    fingerprint: str = Field(min_length=1, max_length=256)
    machine_id: str | None = Field(default=None, max_length=64)
    alert: dict[str, Any] = Field(default_factory=dict)
    occurred_at: datetime | None = None

    @field_validator("source")
    @classmethod
    def validate_source(cls, value: str) -> str:
        text = value.strip().lower()
        import re

        if not re.fullmatch(ALLOWED_SOURCE_RE, text):
            raise ValueError("source must match ^[a-z][a-z0-9_.-]{0,63}$")
        return text

    @field_validator("service", "target", "fingerprint")
    @classmethod
    def validate_text(cls, value: str, info: Any) -> str:
        text = value.strip()
        if not text:
            raise ValueError(f"{info.field_name} must not be empty")
        return _reject_control_chars(text, info.field_name)

    @field_validator("severity")
    @classmethod
    def validate_severity(cls, value: str) -> str:
        text = value.strip().lower()
        if text not in ALLOWED_SEVERITIES:
            raise ValueError(f"severity must be one of {sorted(ALLOWED_SEVERITIES)}")
        return text

    @field_validator("machine_id")
    @classmethod
    def validate_machine_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        text = value.strip().lower()
        if not text:
            raise ValueError("machine_id must not be empty")
        import re

        if not re.fullmatch(r"^[a-z0-9][a-z0-9_.-]{0,63}$", text):
            raise ValueError("machine_id has invalid format")
        return text

    @field_validator("alert")
    @classmethod
    def validate_alert(cls, value: dict[str, Any]) -> dict[str, Any]:
        try:
            size = len(json.dumps(value, ensure_ascii=False).encode("utf-8"))
        except (TypeError, ValueError) as exc:
            raise ValueError("alert must be JSON-serializable") from exc
        if size > 65536:
            raise ValueError("alert payload must not exceed 64 KiB")
        return value

    @field_validator("occurred_at")
    @classmethod
    def validate_occurred_at(cls, value: datetime | None) -> datetime | None:
        return as_utc(value) if value is not None else None


class AckRequest(StrictModel):
    request_id: str = Field(min_length=1, max_length=128)
    operator: str | None = Field(default=None, max_length=128)
    note: str | None = Field(default=None, max_length=1000)

    @field_validator("request_id")
    @classmethod
    def clean_text(cls, value: str, info: Any) -> str:
        return _strip_nonempty(value, info.field_name)

    @field_validator("operator")
    @classmethod
    def clean_operator(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _strip_nonempty(value, "operator")


class ApproveRequest(StrictModel):
    approval_id: str = Field(min_length=1, max_length=80)
    approved_action: str = Field(min_length=1, max_length=128)
    approved_params_hash: str | None = Field(default=None, max_length=100)
    approved_params: dict[str, Any] | None = None
    operator: str | None = Field(default=None, max_length=128)
    approved_by: str | None = Field(default=None, max_length=128)
    expires_at: datetime | None = None
    reason: str | None = Field(default=None, max_length=1000)

    @field_validator("approval_id", "approved_action")
    @classmethod
    def clean_text(cls, value: str, info: Any) -> str:
        return _strip_nonempty(value, info.field_name)

    @model_validator(mode="after")
    def validate_binding(self) -> "ApproveRequest":
        if not self.approved_params_hash and self.approved_params is None:
            raise ValueError("approved_params_hash or approved_params is required")
        if self.expires_at is not None:
            self.expires_at = as_utc(self.expires_at)
        return self

    @property
    def actor(self) -> str:
        return (self.operator or self.approved_by or "").strip()


class RejectRequest(StrictModel):
    approval_id: str = Field(min_length=1, max_length=80)
    operator: str | None = Field(default=None, max_length=128)
    approved_by: str | None = Field(default=None, max_length=128)
    reason: str | None = Field(default=None, max_length=1000)
    approved_action: str | None = Field(default=None, max_length=128)
    approved_params_hash: str | None = Field(default=None, max_length=100)

    @field_validator("approval_id")
    @classmethod
    def clean_approval(cls, value: str) -> str:
        return _strip_nonempty(value, "approval_id")

    @property
    def actor(self) -> str:
        return (self.operator or self.approved_by or "").strip()


class ResolveRequest(StrictModel):
    request_id: str = Field(min_length=1, max_length=128)
    operator: str | None = Field(default=None, max_length=128)
    resolution: str | dict[str, Any] | None = None
    health_check: dict[str, Any] | bool | str | None = None
    manual_close: bool = False
    note: str | None = Field(default=None, max_length=2000)

    @field_validator("request_id")
    @classmethod
    def clean_text(cls, value: str, info: Any) -> str:
        return _strip_nonempty(value, info.field_name)

    @field_validator("operator")
    @classmethod
    def clean_operator(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _strip_nonempty(value, "operator")


class TransitionRequest(StrictModel):
    target_status: str
    operator: str = Field(default="system", max_length=128)
    request_id: str | None = Field(default=None, max_length=128)
    details: dict[str, Any] = Field(default_factory=dict)
    event_type: str | None = Field(default=None, max_length=80)
    approval_id: str | None = Field(default=None, max_length=80)
    proposed_action: str | None = Field(default=None, max_length=128)
    approved_params_hash: str | None = Field(default=None, max_length=100)
    approved_params: dict[str, Any] | None = None
    approval_expires_at: datetime | None = None
    reason: str | None = Field(default=None, max_length=1000)

    @field_validator("target_status")
    @classmethod
    def clean_status(cls, value: str) -> str:
        return _strip_nonempty(value, "target_status").upper()

    @field_validator("operator")
    @classmethod
    def clean_operator(cls, value: str) -> str:
        return _strip_nonempty(value, "operator")

    @field_validator(
        "request_id",
        "event_type",
        "approval_id",
        "proposed_action",
        "approved_params_hash",
    )
    @classmethod
    def clean_optional_text(cls, value: str | None, info: Any) -> str | None:
        if value is None:
            return None
        return _strip_nonempty(value, info.field_name)

    @field_validator("approval_expires_at")
    @classmethod
    def clean_expiry(cls, value: datetime | None) -> datetime | None:
        return as_utc(value) if value is not None else None


class TriageGuidanceRequest(StrictModel):
    request_id: str = Field(min_length=1, max_length=128)
    operator: str | None = Field(default=None, max_length=128)
    guidance: str = Field(min_length=1, max_length=2000)

    @field_validator("request_id")
    @classmethod
    def clean_request_id(cls, value: str) -> str:
        return _strip_nonempty(value, "request_id")

    @field_validator("operator")
    @classmethod
    def clean_operator(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _strip_nonempty(value, "operator")

    @field_validator("guidance")
    @classmethod
    def clean_guidance(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("guidance must not be empty")
        if any(
            (ord(char) < 32 and char not in "\n\r\t") or ord(char) == 127
            for char in text
        ):
            raise ValueError("guidance must not contain control characters")
        return text


class DshPiPermissionModeRequest(StrictModel):
    permission_mode: Literal["read-only", "workspace-write", "danger-full-access"]


class DshPiPermissionRequestCreate(StrictModel):
    request_id: str | None = Field(default=None, max_length=80)
    session_id: str | None = Field(default=None, max_length=128)
    tool_name: str = Field(min_length=1, max_length=128)
    call_id: str | None = Field(default=None, max_length=128)
    reason: str | None = Field(default=None, max_length=2000)
    ttl_seconds: int = Field(default=600, ge=5, le=86400)

    @field_validator("request_id", "session_id", "call_id", "reason")
    @classmethod
    def clean_optional_text(cls, value: str | None, info: Any) -> str | None:
        if value is None:
            return None
        text = value.strip()
        if not text:
            return None
        return _reject_control_chars(text, info.field_name)

    @field_validator("tool_name")
    @classmethod
    def clean_tool_name(cls, value: str) -> str:
        return _strip_nonempty(value, "tool_name")


class DshPiPermissionDecisionRequest(StrictModel):
    decision: Literal["approved", "rejected", "cancelled"]


class ExecutionReport(StrictModel):
    request_id: str = Field(min_length=1, max_length=128)
    action: str = Field(min_length=1, max_length=128)
    target: str = Field(min_length=1, max_length=256)
    success: bool
    exit_code: int | None = None
    result: dict[str, Any] = Field(default_factory=dict)
    error: dict[str, Any] | str | None = None
    duration_ms: int | None = Field(default=None, ge=0)
    operator: str = Field(default="system", max_length=128)

    @field_validator("request_id", "action", "target", "operator")
    @classmethod
    def clean_text(cls, value: str, info: Any) -> str:
        return _strip_nonempty(value, info.field_name)


class HealthCheckReport(StrictModel):
    request_id: str = Field(min_length=1, max_length=128)
    action: str = Field(min_length=1, max_length=128)
    success: bool
    result: dict[str, Any] = Field(default_factory=dict)
    error: dict[str, Any] | str | None = None
    operator: str = Field(default="system", max_length=128)

    @field_validator("request_id", "action", "operator")
    @classmethod
    def clean_text(cls, value: str, info: Any) -> str:
        return _strip_nonempty(value, info.field_name)


class ApprovalCreateRequest(StrictModel):
    approval_id: str | None = Field(default=None, max_length=80)
    approved_action: str = Field(min_length=1, max_length=128)
    approved_params_hash: str | None = Field(default=None, max_length=100)
    approved_params: dict[str, Any] | None = None
    expires_at: datetime | None = None
    action_kind: str = Field(default="approval", pattern=r"^[a-z_]{1,32}$")

    @field_validator("approved_action")
    @classmethod
    def clean_action(cls, value: str) -> str:
        return _strip_nonempty(value, "approved_action")

    @field_validator("approval_id")
    @classmethod
    def clean_approval(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _strip_nonempty(value, "approval_id")

    @field_validator("expires_at")
    @classmethod
    def clean_expiry(cls, value: datetime | None) -> datetime | None:
        return as_utc(value) if value is not None else None

    @model_validator(mode="after")
    def validate_binding(self) -> "ApprovalCreateRequest":
        if not self.approved_params_hash and self.approved_params is None:
            raise ValueError("approved_params_hash or approved_params is required")
        return self


class BindNotificationActionRequest(StrictModel):
    approval_id: str = Field(min_length=1, max_length=80)
    notification_action_id: str = Field(min_length=1, max_length=128)

    @field_validator("approval_id", "notification_action_id")
    @classmethod
    def clean_text(cls, value: str, info: Any) -> str:
        return _strip_nonempty(value, info.field_name)


class CallbackPayload(StrictModel):
    """Direct signed callback payload (CONTRACT-APPROVAL-CALLBACK v1)."""

    incident_id: str = Field(min_length=1, max_length=64)
    action_id: str = Field(min_length=1, max_length=128)
    decision: str = Field(min_length=1, max_length=32)
    approved_action: str | None = Field(default=None, max_length=128)
    approved_params_hash: str | None = Field(default=None, max_length=100)
    operator: str | None = Field(default=None, max_length=128)
    occurred_at: datetime | None = None

    @field_validator("decision")
    @classmethod
    def clean_decision(cls, value: str) -> str:
        return _strip_nonempty(value, "decision").lower()

    @field_validator("incident_id", "action_id")
    @classmethod
    def clean_identifier(cls, value: str, info: Any) -> str:
        return _strip_nonempty(value, info.field_name)

    @field_validator("occurred_at")
    @classmethod
    def clean_occurred(cls, value: datetime | None) -> datetime | None:
        return as_utc(value) if value is not None else None


class UserCreate(StrictModel):
    username: str = Field(min_length=2, max_length=32)
    display_name: str | None = Field(default=None, max_length=256)
    role: Literal["viewer", "operator", "admin"] = "viewer"
    active: bool = True
    machine_scope: list[str] = Field(default_factory=list, max_length=64)

    @field_validator("username")
    @classmethod
    def clean_username(cls, value: str) -> str:
        return _strip_nonempty(value, "username").lower()

    @field_validator("display_name")
    @classmethod
    def clean_display_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _strip_nonempty(value, "display_name")


class AdminLoginRequest(StrictModel):
    username: str = Field(min_length=1, max_length=32)
    password: str = Field(min_length=1, max_length=1024)

    @field_validator("username")
    @classmethod
    def clean_username(cls, value: str) -> str:
        return _strip_nonempty(value, "username").lower()

    @field_validator("password")
    @classmethod
    def clean_password(cls, value: str) -> str:
        return _reject_control_chars(value, "password")


class UserUpdate(StrictModel):
    display_name: str | None = Field(default=None, max_length=256)
    role: Literal["viewer", "operator", "admin"] | None = None
    active: bool | None = None
    machine_scope: list[str] | None = Field(default=None, max_length=64)

    @field_validator("display_name")
    @classmethod
    def clean_display_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _strip_nonempty(value, "display_name")


class TokenCreate(StrictModel):
    label: str = Field(min_length=1, max_length=128)
    expires_at: datetime | None = None

    @field_validator("label")
    @classmethod
    def clean_label(cls, value: str) -> str:
        return _strip_nonempty(value, "label")

    @field_validator("expires_at")
    @classmethod
    def clean_expires_at(cls, value: datetime | None) -> datetime | None:
        return as_utc(value) if value is not None else None


class MachineCreate(StrictModel):
    machine_id: str = Field(min_length=1, max_length=64)
    name: str | None = Field(default=None, max_length=128)
    address: str | None = Field(default=None, max_length=255)
    transport: Literal["local", "ssh"] = "local"
    environment: str = Field(default="production", min_length=1, max_length=64)
    tags: list[str] = Field(default_factory=list)
    aliases: list[str] = Field(default_factory=list)
    enabled: bool = True
    description: str | None = Field(default=None, max_length=2000)
    ssh_user: str | None = Field(default=None, max_length=128)
    ssh_port: int = Field(default=22, ge=1, le=65535)
    ssh_key_env: str | None = Field(default=None, max_length=128)
    manifest_path: str | None = Field(default=None, max_length=1024)

    @field_validator("machine_id")
    @classmethod
    def clean_machine_id(cls, value: str) -> str:
        text = _strip_nonempty(value, "machine_id").lower()
        import re

        if not re.fullmatch(r"^[a-z0-9][a-z0-9_.-]{0,63}$", text):
            raise ValueError("machine_id has invalid format")
        return text

    @field_validator("name", "address", "environment", "description", "ssh_user", "manifest_path")
    @classmethod
    def clean_optional_text(cls, value: str | None, info: Any) -> str | None:
        if value is None:
            return None
        return _reject_control_chars(value.strip(), info.field_name)


class MachineUpdate(StrictModel):
    name: str | None = Field(default=None, max_length=128)
    description: str | None = Field(default=None, max_length=2000)
    enabled: bool | None = None
    environment: str | None = Field(default=None, max_length=64)
    tags: list[str] | None = None
    aliases: list[str] | None = None
    address: str | None = Field(default=None, max_length=255)
    transport: Literal["local", "ssh"] | None = None
    ssh_user: str | None = Field(default=None, max_length=128)
    ssh_port: int | None = Field(default=None, ge=1, le=65535)
    ssh_key_env: str | None = Field(default=None, max_length=128)
    manifest_path: str | None = Field(default=None, max_length=1024)

    @field_validator(
        "name",
        "description",
        "environment",
        "address",
        "ssh_user",
        "ssh_key_env",
        "manifest_path",
    )
    @classmethod
    def clean_optional_text(cls, value: str | None, info: Any) -> str | None:
        if value is None:
            return None
        return _reject_control_chars(value.strip(), info.field_name)


class JobCreate(StrictModel):
    action: str = Field(min_length=1, max_length=128)
    target: str = Field(min_length=1, max_length=256)
    params: dict[str, Any] = Field(default_factory=dict)
    incident_id: str | None = Field(default=None, max_length=64)
    machine_id: str | None = Field(default=None, max_length=64)
    idempotency_key: str | None = Field(default=None, max_length=200)
    risk_level: Literal["low", "medium", "high", "critical"] = "medium"
    lease_seconds: int | None = Field(default=None, ge=10, le=86400)
    max_attempts: int | None = Field(default=None, ge=1, le=20)
    requested_by: str | None = Field(default=None, max_length=128)

    @field_validator("action", "target")
    @classmethod
    def clean_text(cls, value: str, info: Any) -> str:
        return _strip_nonempty(value, info.field_name)

    @field_validator("incident_id", "machine_id", "idempotency_key", "requested_by")
    @classmethod
    def clean_optional_text(cls, value: str | None, info: Any) -> str | None:
        if value is None:
            return None
        return _strip_nonempty(value, info.field_name)

    @field_validator("params")
    @classmethod
    def validate_params(cls, value: dict[str, Any]) -> dict[str, Any]:
        try:
            size = len(json.dumps(value, ensure_ascii=False).encode("utf-8"))
        except (TypeError, ValueError) as exc:
            raise ValueError("params must be JSON-serializable") from exc
        if size > 65536:
            raise ValueError("params must not exceed 64 KiB")
        return value


class JobClaimRequest(StrictModel):
    worker_id: str | None = Field(default=None, max_length=128)
    lease_seconds: int | None = Field(default=None, ge=10, le=86400)

    @field_validator("worker_id")
    @classmethod
    def clean_worker(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _strip_nonempty(value, "worker_id")


class JobHeartbeatRequest(StrictModel):
    lease_token: str = Field(min_length=8, max_length=256)
    lease_seconds: int | None = Field(default=None, ge=10, le=86400)

    @field_validator("lease_token")
    @classmethod
    def clean_token(cls, value: str) -> str:
        return _strip_nonempty(value, "lease_token")


class JobCompleteRequest(StrictModel):
    lease_token: str = Field(min_length=8, max_length=256)
    result: dict[str, Any] = Field(default_factory=dict)
    exit_code: int | None = None
    duration_ms: int | None = Field(default=None, ge=0)
    log_summary: str | None = Field(default=None, max_length=2000)

    @field_validator("lease_token")
    @classmethod
    def clean_token(cls, value: str) -> str:
        return _strip_nonempty(value, "lease_token")

    @field_validator("log_summary")
    @classmethod
    def clean_log(cls, value: str | None) -> str | None:
        if value is None:
            return None
        text = value.strip()
        if any(ord(char) < 32 and char not in "\n\r\t" for char in text):
            raise ValueError("log_summary must not contain control characters")
        return text


class JobFailRequest(StrictModel):
    lease_token: str = Field(min_length=8, max_length=256)
    error: dict[str, Any] | str
    result: dict[str, Any] = Field(default_factory=dict)
    exit_code: int | None = None
    duration_ms: int | None = Field(default=None, ge=0)
    log_summary: str | None = Field(default=None, max_length=2000)

    @field_validator("lease_token")
    @classmethod
    def clean_token(cls, value: str) -> str:
        return _strip_nonempty(value, "lease_token")

    @field_validator("log_summary")
    @classmethod
    def clean_log(cls, value: str | None) -> str | None:
        if value is None:
            return None
        text = value.strip()
        if any(ord(char) < 32 and char not in "\n\r\t" for char in text):
            raise ValueError("log_summary must not contain control characters")
        return text


class JobCancelRequest(StrictModel):
    reason: str | None = Field(default=None, max_length=1000)


class JobLogCreate(StrictModel):
    lease_token: str = Field(min_length=8, max_length=256)
    level: Literal["info", "warning", "error"] = "info"
    message: str = Field(min_length=1, max_length=2000)
    data: dict[str, Any] = Field(default_factory=dict)

    @field_validator("lease_token", "message")
    @classmethod
    def clean_text(cls, value: str, info: Any) -> str:
        return _strip_nonempty(value, info.field_name)

    @field_validator("data")
    @classmethod
    def validate_data(cls, value: dict[str, Any]) -> dict[str, Any]:
        try:
            size = len(json.dumps(value, ensure_ascii=False).encode("utf-8"))
        except (TypeError, ValueError) as exc:
            raise ValueError("data must be JSON-serializable") from exc
        if size > 16384:
            raise ValueError("data must not exceed 16 KiB")
        return value


class MaintenanceWindowCreate(StrictModel):
    name: str = Field(min_length=1, max_length=256)
    machine_id: str | None = Field(default=None, max_length=64)
    service: str | None = Field(default=None, max_length=256)
    alert_name: str | None = Field(default=None, max_length=128)
    starts_at: datetime
    ends_at: datetime
    reason: str | None = Field(default=None, max_length=1000)
    active: bool = True

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        return _strip_nonempty(value, "name")

    @field_validator("machine_id", "service", "alert_name")
    @classmethod
    def clean_optional(cls, value: str | None, info: Any) -> str | None:
        if value is None:
            return None
        text = value.strip()
        return _strip_nonempty(text, info.field_name) if text else None

    @field_validator("starts_at", "ends_at")
    @classmethod
    def clean_times(cls, value: datetime) -> datetime:
        return as_utc(value)

    @model_validator(mode="after")
    def validate_window(self) -> "MaintenanceWindowCreate":
        if self.ends_at <= self.starts_at:
            raise ValueError("ends_at must be after starts_at")
        if not any((self.machine_id, self.service, self.alert_name)):
            raise ValueError("window must match at least one of machine_id, service, alert_name")
        return self


class ScheduledOpCreate(StrictModel):
    name: str = Field(min_length=1, max_length=256)
    cron: str = Field(min_length=5, max_length=128)
    action: str = Field(min_length=1, max_length=128)
    target: str = Field(min_length=1, max_length=256)
    params: dict[str, Any] = Field(default_factory=dict)
    enabled: bool = True

    @field_validator("name", "cron", "action", "target")
    @classmethod
    def clean_text(cls, value: str, info: Any) -> str:
        return _strip_nonempty(value, info.field_name)

    @field_validator("params")
    @classmethod
    def validate_params(cls, value: dict[str, Any]) -> dict[str, Any]:
        try:
            size = len(json.dumps(value, ensure_ascii=False).encode("utf-8"))
        except (TypeError, ValueError) as exc:
            raise ValueError("params must be JSON-serializable") from exc
        if size > 65536:
            raise ValueError("params must not exceed 64 KiB")
        return value


class BatchRolloutCreate(StrictModel):
    name: str = Field(min_length=1, max_length=256)
    action: str = Field(min_length=1, max_length=128)
    targets: list[str] = Field(min_length=1, max_length=128)
    params: dict[str, Any] = Field(default_factory=dict)
    batch_size: int = Field(default=1, ge=1, le=128)
    canary: bool = True

    @field_validator("name", "action")
    @classmethod
    def clean_text(cls, value: str, info: Any) -> str:
        return _strip_nonempty(value, info.field_name)

    @field_validator("targets")
    @classmethod
    def clean_targets(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        for item in value:
            text = _strip_nonempty(str(item), "targets")
            if text not in cleaned:
                cleaned.append(text)
        if not cleaned:
            raise ValueError("targets must not be empty")
        return cleaned

    @field_validator("params")
    @classmethod
    def validate_params(cls, value: dict[str, Any]) -> dict[str, Any]:
        try:
            size = len(json.dumps(value, ensure_ascii=False).encode("utf-8"))
        except (TypeError, ValueError) as exc:
            raise ValueError("params must be JSON-serializable") from exc
        if size > 65536:
            raise ValueError("params must not exceed 64 KiB")
        return value


class ChangeRecordCreate(StrictModel):
    source: str = Field(default="platform", min_length=1, max_length=64)
    machine_id: str | None = Field(default=None, max_length=64)
    service: str | None = Field(default=None, max_length=256)
    summary: str = Field(min_length=1, max_length=500)
    details: dict[str, Any] = Field(default_factory=dict)
    external_id: str | None = Field(default=None, max_length=128)
    changed_at: datetime | None = None

    @field_validator("source", "summary")
    @classmethod
    def clean_text(cls, value: str, info: Any) -> str:
        return _strip_nonempty(value, info.field_name)

    @field_validator("machine_id", "service", "external_id")
    @classmethod
    def clean_optional(cls, value: str | None, info: Any) -> str | None:
        if value is None:
            return None
        text = value.strip()
        return _strip_nonempty(text, info.field_name) if text else None

    @field_validator("changed_at")
    @classmethod
    def clean_changed_at(cls, value: datetime | None) -> datetime | None:
        return as_utc(value) if value is not None else None


class KnowledgeEntryCreate(StrictModel):
    kind: Literal["runbook", "postmortem", "note"] = "runbook"
    title: str = Field(min_length=1, max_length=256)
    service: str | None = Field(default=None, max_length=256)
    alert_name: str | None = Field(default=None, max_length=128)
    action: str | None = Field(default=None, max_length=128)
    summary: str = Field(default="", max_length=2000)
    content: dict[str, Any] = Field(default_factory=dict)

    @field_validator("title")
    @classmethod
    def clean_title(cls, value: str) -> str:
        return _strip_nonempty(value, "title")

    @field_validator("service", "alert_name", "action")
    @classmethod
    def clean_optional(cls, value: str | None, info: Any) -> str | None:
        if value is None:
            return None
        text = value.strip()
        return _strip_nonempty(text, info.field_name) if text else None

    @field_validator("content")
    @classmethod
    def validate_content(cls, value: dict[str, Any]) -> dict[str, Any]:
        try:
            size = len(json.dumps(value, ensure_ascii=False).encode("utf-8"))
        except (TypeError, ValueError) as exc:
            raise ValueError("content must be JSON-serializable") from exc
        if size > 65536:
            raise ValueError("content must not exceed 64 KiB")
        return value


class SecretReferenceCreate(StrictModel):
    name: str = Field(min_length=1, max_length=256)
    backend: Literal["env", "vault", "kms", "sops", "file"] = "env"
    owner: str | None = Field(default=None, max_length=128)
    description: str | None = Field(default=None, max_length=2000)
    expires_at: datetime | None = None
    rotation_due_at: datetime | None = None
    active: bool = True

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        return _strip_nonempty(value, "name")

    @field_validator("owner", "description")
    @classmethod
    def clean_optional(cls, value: str | None, info: Any) -> str | None:
        if value is None:
            return None
        text = value.strip()
        return _strip_nonempty(text, info.field_name) if text else None

    @field_validator("expires_at", "rotation_due_at")
    @classmethod
    def clean_times(cls, value: datetime | None) -> datetime | None:
        return as_utc(value) if value is not None else None


class BreakGlassCreate(StrictModel):
    machine_id: str | None = Field(default=None, max_length=64)
    action: str | None = Field(default=None, max_length=128)
    justification: str = Field(min_length=1, max_length=2000)
    expires_at: datetime

    @field_validator("machine_id", "action")
    @classmethod
    def clean_optional(cls, value: str | None, info: Any) -> str | None:
        if value is None:
            return None
        text = value.strip()
        return _strip_nonempty(text, info.field_name) if text else None

    @field_validator("justification")
    @classmethod
    def clean_justification(cls, value: str) -> str:
        return _strip_nonempty(value, "justification")

    @field_validator("expires_at")
    @classmethod
    def clean_expires(cls, value: datetime) -> datetime:
        return as_utc(value)


class NetworkSecurityEventCreate(StrictModel):
    sensor: str = Field(min_length=1, max_length=64)
    event_type: str = Field(min_length=1, max_length=128)
    severity: str = Field(min_length=1, max_length=32)
    src_ip: str | None = Field(default=None, max_length=64)
    dst_ip: str | None = Field(default=None, max_length=64)
    dst_port: int | None = Field(default=None, ge=1, le=65535)
    protocol: str | None = Field(default=None, max_length=16)
    action: str = Field(default="detected", min_length=1, max_length=32)
    machine_id: str | None = Field(default=None, max_length=64)
    target: str | None = Field(default=None, max_length=256)
    rule_id: str | None = Field(default=None, max_length=128)
    occurred_at: datetime | None = None
    details: dict[str, Any] = Field(default_factory=dict)
    external_id: str | None = Field(default=None, max_length=128)
    create_incident: bool = True

    @field_validator("sensor")
    @classmethod
    def validate_sensor(cls, value: str) -> str:
        text = _strip_nonempty(value, "sensor").lower()
        import re

        if not re.fullmatch(r"[a-z0-9][a-z0-9_.:-]{0,63}", text):
            raise ValueError("sensor has invalid format")
        return text

    @field_validator("event_type", "target", "rule_id", "external_id")
    @classmethod
    def clean_text(cls, value: str | None, info: Any) -> str | None:
        if value is None:
            return None
        text = value.strip()
        return _strip_nonempty(text, info.field_name) if text else None

    @field_validator("severity")
    @classmethod
    def validate_severity(cls, value: str) -> str:
        text = value.strip().lower()
        if text not in ALLOWED_SEVERITIES:
            raise ValueError(f"severity must be one of {sorted(ALLOWED_SEVERITIES)}")
        return text

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def validate_ip(cls, value: str | None, info: Any) -> str | None:
        if value is None:
            return None
        text = value.strip()
        if not text:
            return None
        import ipaddress

        try:
            return str(ipaddress.ip_address(text))
        except ValueError as exc:
            raise ValueError(f"{info.field_name} must be a valid IP address") from exc

    @field_validator("protocol")
    @classmethod
    def validate_protocol(cls, value: str | None) -> str | None:
        if value is None:
            return None
        text = value.strip().lower()
        if not text:
            return None
        import re

        if not re.fullmatch(r"[a-z0-9][a-z0-9_+.-]{0,15}", text):
            raise ValueError("protocol has invalid format")
        return text

    @field_validator("action")
    @classmethod
    def validate_action(cls, value: str) -> str:
        text = _strip_nonempty(value, "action").lower()
        if text not in {"detected", "blocked", "allowed", "unknown"}:
            raise ValueError("action must be one of detected, blocked, allowed, unknown")
        return text

    @field_validator("machine_id")
    @classmethod
    def validate_machine_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        text = value.strip().lower()
        if not text:
            return None
        import re

        if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,63}", text):
            raise ValueError("machine_id has invalid format")
        return text

    @field_validator("details")
    @classmethod
    def validate_details(cls, value: dict[str, Any]) -> dict[str, Any]:
        try:
            size = len(json.dumps(value, ensure_ascii=False).encode("utf-8"))
        except (TypeError, ValueError) as exc:
            raise ValueError("details must be JSON-serializable") from exc
        if size > 16384:
            raise ValueError("details must not exceed 16 KiB")
        return value

    @field_validator("occurred_at")
    @classmethod
    def validate_occurred_at(cls, value: datetime | None) -> datetime | None:
        return as_utc(value) if value is not None else None


class NetworkSecurityEventStatusRequest(StrictModel):
    status: str = Field(min_length=1, max_length=32)
    note: str | None = Field(default=None, max_length=1000)

    @field_validator("status")
    @classmethod
    def validate_status(cls, value: str) -> str:
        text = value.strip().lower()
        if text not in {"acknowledged", "mitigated", "closed", "false_positive"}:
            raise ValueError(
                "status must be one of acknowledged, mitigated, closed, false_positive"
            )
        return text

    @field_validator("note")
    @classmethod
    def clean_note(cls, value: str | None) -> str | None:
        if value is None:
            return None
        text = value.strip()
        return _strip_nonempty(text, "note") if text else None


class NetworkBlockRuleCreate(StrictModel):
    indicator: str = Field(min_length=1, max_length=64)
    reason: str = Field(min_length=1, max_length=500)
    expires_at: datetime | None = None
    source_event_id: str | None = Field(default=None, max_length=80)

    @field_validator("indicator")
    @classmethod
    def validate_indicator(cls, value: str) -> str:
        text = _strip_nonempty(value, "indicator")
        import ipaddress

        try:
            if "/" in text:
                network = ipaddress.ip_network(text, strict=False)
                canonical = str(network)
            else:
                canonical = str(ipaddress.ip_address(text))
        except ValueError as exc:
            raise ValueError("indicator must be a valid IPv4/IPv6 address or CIDR") from exc
        if len(canonical) > 64:
            raise ValueError("indicator is too long")
        return canonical

    @field_validator("reason")
    @classmethod
    def clean_reason(cls, value: str) -> str:
        return _strip_nonempty(value, "reason")

    @field_validator("source_event_id")
    @classmethod
    def clean_source_event_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        text = value.strip()
        return _strip_nonempty(text, "source_event_id") if text else None

    @field_validator("expires_at")
    @classmethod
    def clean_expires_at(cls, value: datetime | None) -> datetime | None:
        return as_utc(value) if value is not None else None


def _finite_number(value: float | None) -> float | None:
    if value is None:
        return None
    if not math.isfinite(float(value)):
        raise ValueError("value must be finite")
    return float(value)


class ResourceCpuMetrics(StrictModel):
    usage_percent: float | None = Field(default=None, ge=0, le=100)
    load_1: float | None = Field(default=None, ge=0, le=100000)
    load_5: float | None = Field(default=None, ge=0, le=100000)
    load_15: float | None = Field(default=None, ge=0, le=100000)
    cores: int | None = Field(default=None, ge=1, le=4096)

    @field_validator("usage_percent", "load_1", "load_5", "load_15")
    @classmethod
    def validate_finite(cls, value: float | None) -> float | None:
        return _finite_number(value)


class ResourceMemoryMetrics(StrictModel):
    total_bytes: int = Field(ge=0)
    used_bytes: int = Field(ge=0)
    available_bytes: int | None = Field(default=None, ge=0)
    usage_percent: float | None = Field(default=None, ge=0, le=100)
    swap_total_bytes: int | None = Field(default=None, ge=0)
    swap_used_bytes: int | None = Field(default=None, ge=0)
    swap_usage_percent: float | None = Field(default=None, ge=0, le=100)

    @field_validator("usage_percent", "swap_usage_percent")
    @classmethod
    def validate_finite(cls, value: float | None) -> float | None:
        return _finite_number(value)


class ResourceDiskMetrics(StrictModel):
    mount_point: str = Field(default="/", min_length=1, max_length=256)
    total_bytes: int = Field(ge=0)
    used_bytes: int = Field(ge=0)
    available_bytes: int | None = Field(default=None, ge=0)
    usage_percent: float | None = Field(default=None, ge=0, le=100)

    @field_validator("usage_percent")
    @classmethod
    def validate_finite(cls, value: float | None) -> float | None:
        return _finite_number(value)


class ResourceGpuDevice(StrictModel):
    index: int = Field(ge=0, le=64)
    name: str = Field(min_length=1, max_length=128)
    memory_total_mb: float | None = Field(default=None, ge=0)
    memory_used_mb: float | None = Field(default=None, ge=0)
    utilization_percent: float | None = Field(default=None, ge=0, le=100)
    temperature_c: float | None = Field(default=None, ge=-50, le=200)

    @field_validator(
        "memory_total_mb",
        "memory_used_mb",
        "utilization_percent",
        "temperature_c",
    )
    @classmethod
    def validate_finite(cls, value: float | None) -> float | None:
        return _finite_number(value)


class ResourceGpuMetrics(StrictModel):
    available: bool = False
    count: int = Field(default=0, ge=0, le=16)
    devices: list[ResourceGpuDevice] = Field(default_factory=list, max_length=16)


class ResourceNetworkInterface(StrictModel):
    name: str = Field(min_length=1, max_length=64)
    rx_bytes: int = Field(ge=0)
    tx_bytes: int = Field(ge=0)
    rx_packets: int | None = Field(default=None, ge=0)
    tx_packets: int | None = Field(default=None, ge=0)
    rx_errors: int | None = Field(default=None, ge=0)
    tx_errors: int | None = Field(default=None, ge=0)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        import re

        text = value.strip()
        if not re.fullmatch(r"[A-Za-z0-9_.:@-]{1,64}", text):
            raise ValueError("network interface name has invalid format")
        return text


class ResourceNetworkMetrics(StrictModel):
    interfaces: list[ResourceNetworkInterface] = Field(
        default_factory=list, max_length=64
    )
    rx_bytes_total: int = Field(default=0, ge=0)
    tx_bytes_total: int = Field(default=0, ge=0)


class ResourceSnapshotCreate(StrictModel):
    schema_version: Literal[1] = 1
    collected_at: datetime
    source: str = Field(default="ssh", min_length=1, max_length=32)
    hostname: str | None = Field(default=None, max_length=256)
    os: str | None = Field(default=None, max_length=256)
    kernel: str | None = Field(default=None, max_length=256)
    cpu: ResourceCpuMetrics
    memory: ResourceMemoryMetrics
    disk: ResourceDiskMetrics
    gpu: ResourceGpuMetrics = Field(default_factory=ResourceGpuMetrics)
    network: ResourceNetworkMetrics
    uptime_seconds: float | None = Field(default=None, ge=0)

    @field_validator("source")
    @classmethod
    def validate_source(cls, value: str) -> str:
        import re

        text = value.strip().lower()
        if not re.fullmatch(r"[a-z][a-z0-9_.-]{0,31}", text):
            raise ValueError("source has invalid format")
        return text

    @field_validator("hostname", "os", "kernel")
    @classmethod
    def clean_text(cls, value: str | None) -> str | None:
        if value is None:
            return None
        text = value.strip()
        if not text:
            return None
        return _reject_control_chars(text, "text")[:256]

    @field_validator("uptime_seconds")
    @classmethod
    def validate_uptime(cls, value: float | None) -> float | None:
        return _finite_number(value)

    @field_validator("collected_at")
    @classmethod
    def clean_collected_at(cls, value: datetime) -> datetime:
        return as_utc(value)


class NetworkAttackSource(StrictModel):
    ip: str = Field(min_length=1, max_length=64)
    count: int = Field(ge=1, le=1_000_000_000)

    @field_validator("ip")
    @classmethod
    def validate_ip(cls, value: str) -> str:
        import ipaddress

        try:
            return str(ipaddress.ip_address(value.strip()))
        except ValueError as exc:
            raise ValueError("top source ip must be a valid IP address") from exc


def _count_map(value: Any, field_name: str) -> dict[str, int]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError(f"{field_name} must be an object")
    if len(value) > 32:
        raise ValueError(f"{field_name} has too many keys")
    cleaned: dict[str, int] = {}
    for key, count in value.items():
        if not isinstance(key, str) or not key.strip() or len(key) > 64:
            raise ValueError(f"{field_name} keys must be short non-empty strings")
        if any(ord(char) < 32 or ord(char) == 127 for char in key):
            raise ValueError(f"{field_name} keys must not contain control characters")
        if isinstance(count, bool) or not isinstance(count, int) or count < 0 or count > 1_000_000_000:
            raise ValueError(f"{field_name} values must be non-negative integers")
        cleaned[key.strip()] = count
    return cleaned


class NetworkAttackDailyCreate(StrictModel):
    day: date
    attempts: int = Field(default=0, ge=0, le=1_000_000_000)
    blocked: int = Field(default=0, ge=0, le=1_000_000_000)
    unique_sources: int = Field(default=0, ge=0, le=1_000_000_000)
    unique_blocked_sources: int | None = Field(default=None, ge=0, le=1_000_000_000)
    top_sources: list[NetworkAttackSource] = Field(default_factory=list, max_length=10)
    source_ips: list[str] = Field(default_factory=list, max_length=500)
    by_type: dict[str, int] = Field(default_factory=dict)
    by_sensor: dict[str, int] = Field(default_factory=dict)
    by_action: dict[str, int] = Field(default_factory=dict)
    first_seen_at: datetime | None = None
    last_seen_at: datetime | None = None

    @field_validator("by_type", "by_sensor", "by_action", mode="before")
    @classmethod
    def validate_maps(cls, value: Any, info: Any) -> dict[str, int]:
        return _count_map(value, info.field_name)

    @field_validator("source_ips")
    @classmethod
    def validate_source_ips(cls, values: list[str]) -> list[str]:
        import ipaddress

        cleaned: list[str] = []
        for value in values:
            try:
                canonical = str(ipaddress.ip_address(value.strip()))
            except ValueError as exc:
                raise ValueError("source_ips must contain valid IP addresses") from exc
            if canonical not in cleaned:
                cleaned.append(canonical)
        return cleaned

    @field_validator("first_seen_at", "last_seen_at")
    @classmethod
    def clean_time(cls, value: datetime | None) -> datetime | None:
        return as_utc(value) if value is not None else None

    @model_validator(mode="after")
    def validate_counts(self) -> "NetworkAttackDailyCreate":
        if self.blocked > self.attempts:
            raise ValueError("blocked must not exceed attempts")
        if self.unique_blocked_sources is None:
            self.unique_blocked_sources = self.unique_sources
        if self.unique_blocked_sources > self.unique_sources:
            raise ValueError("unique_blocked_sources must not exceed unique_sources")
        if len(self.source_ips) > self.unique_sources:
            raise ValueError("source_ips must not exceed unique_sources")
        if self.first_seen_at and self.last_seen_at and self.last_seen_at < self.first_seen_at:
            raise ValueError("last_seen_at must not be before first_seen_at")
        return self


class CollectedNetworkEvent(StrictModel):
    external_id: str = Field(min_length=1, max_length=128)
    sensor: str = Field(min_length=1, max_length=64)
    event_type: str = Field(min_length=1, max_length=128)
    severity: str = Field(min_length=1, max_length=32)
    action: str = Field(default="blocked", min_length=1, max_length=32)
    src_ip: str | None = Field(default=None, max_length=64)
    dst_ip: str | None = Field(default=None, max_length=64)
    dst_port: int | None = Field(default=None, ge=1, le=65535)
    protocol: str | None = Field(default=None, max_length=16)
    occurred_at: datetime
    occurrences: int = Field(default=1, ge=1, le=1_000_000)
    details: dict[str, Any] = Field(default_factory=dict)

    @field_validator("sensor")
    @classmethod
    def validate_sensor(cls, value: str) -> str:
        import re

        text = _strip_nonempty(value.lower(), "sensor")
        if not re.fullmatch(r"[a-z0-9][a-z0-9_.:-]{0,63}", text):
            raise ValueError("sensor has invalid format")
        return text

    @field_validator("event_type", "external_id")
    @classmethod
    def clean_text(cls, value: str, info: Any) -> str:
        text = value.strip()
        return _strip_nonempty(text, info.field_name)

    @field_validator("severity")
    @classmethod
    def validate_severity(cls, value: str) -> str:
        text = value.strip().lower()
        if text not in ALLOWED_SEVERITIES:
            raise ValueError(f"severity must be one of {sorted(ALLOWED_SEVERITIES)}")
        return text

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def validate_ip(cls, value: str | None) -> str | None:
        if value is None:
            return None
        text = value.strip()
        if not text:
            return None
        import ipaddress

        try:
            return str(ipaddress.ip_address(text))
        except ValueError as exc:
            raise ValueError("ip fields must be valid IP addresses") from exc

    @field_validator("protocol")
    @classmethod
    def validate_protocol(cls, value: str | None) -> str | None:
        if value is None:
            return None
        text = value.strip().lower()
        if not text:
            return None
        import re

        if not re.fullmatch(r"[a-z0-9][a-z0-9_+.-]{0,15}", text):
            raise ValueError("protocol has invalid format")
        return text

    @field_validator("action")
    @classmethod
    def validate_action(cls, value: str) -> str:
        text = _strip_nonempty(value.lower(), "action")
        if text not in {"detected", "blocked", "allowed", "unknown"}:
            raise ValueError("action must be one of detected, blocked, allowed, unknown")
        return text

    @field_validator("occurred_at")
    @classmethod
    def clean_occurred_at(cls, value: datetime) -> datetime:
        return as_utc(value)


class NetworkAttackReportCreate(StrictModel):
    schema_version: Literal[1] = 1
    collected_at: datetime
    source: str = Field(default="ssh", min_length=1, max_length=32)
    window_days: int = Field(default=7, ge=1, le=14)
    daily: list[NetworkAttackDailyCreate] = Field(default_factory=list, max_length=14)
    events: list[CollectedNetworkEvent] = Field(default_factory=list, max_length=100)

    @field_validator("source")
    @classmethod
    def validate_source(cls, value: str) -> str:
        import re

        text = value.strip().lower()
        if not re.fullmatch(r"[a-z][a-z0-9_.-]{0,31}", text):
            raise ValueError("source has invalid format")
        return text

    @field_validator("collected_at")
    @classmethod
    def clean_collected_at(cls, value: datetime) -> datetime:
        return as_utc(value)

    @model_validator(mode="after")
    def validate_days(self) -> "NetworkAttackReportCreate":
        days = [item.day for item in self.daily]
        if len(days) != len(set(days)):
            raise ValueError("daily entries must have unique days")
        if len(self.daily) > self.window_days:
            raise ValueError("daily entries exceed window_days")
        return self


def parse_occurred_at(value: str | None) -> datetime:
    parsed = parse_datetime(value)
    return parsed or as_utc(datetime.now().astimezone())

    parsed = parse_datetime(value)
    return parsed or as_utc(datetime.now().astimezone())
