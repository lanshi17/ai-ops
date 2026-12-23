"""Pydantic request models for the Incident API (contract v1)."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .security import as_utc, parse_datetime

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

    @field_validator("name", "description", "environment")
    @classmethod
    def clean_optional_text(cls, value: str | None, info: Any) -> str | None:
        if value is None:
            return None
        return _reject_control_chars(value.strip(), info.field_name)


def parse_occurred_at(value: str | None) -> datetime:
    parsed = parse_datetime(value)
    return parsed or as_utc(datetime.now().astimezone())
