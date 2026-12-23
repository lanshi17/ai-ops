"""Untrusted AI output schema (CONTRACT-AI-ADAPTER v1)."""

from __future__ import annotations

import json
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    ValidationError,
    field_validator,
)


class AIValidationError(Exception):
    def __init__(self, message: str, details: Any = None) -> None:
        super().__init__(message)
        self.code = "AI_INVALID_OUTPUT"
        self.message = message
        self.details = details


class EvidenceItem(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)

    kind: str = Field(min_length=1, max_length=64)
    ref: str = Field(min_length=1, max_length=512)

    @field_validator("kind", "ref")
    @classmethod
    def no_control_chars(cls, value: str) -> str:
        if any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise ValueError("evidence fields must not contain control characters")
        text = value.strip()
        if not text:
            raise ValueError("evidence fields must not be empty")
        return text


class AIDiagnosisOutput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)

    incident_id: str = Field(min_length=1, max_length=128)
    diagnosis: str = Field(min_length=1, max_length=4000)
    confidence: float = Field(ge=0.0, le=1.0)
    recommendation: str = Field(min_length=1, max_length=4000)
    proposed_action: str = Field(min_length=1, max_length=128, pattern=r"^[a-z][a-z0-9_.-]{0,63}$")
    risk_level: Literal["low", "medium", "high", "critical"]
    require_human: StrictBool
    evidence: list[EvidenceItem] = Field(max_length=50)
    reasoning_summary: str = Field(min_length=1, max_length=2000)
    proposed_params: dict[str, Any] | None = None

    @field_validator("confidence", mode="before")
    @classmethod
    def reject_bool_confidence(cls, value: Any) -> Any:
        if isinstance(value, bool):
            raise ValueError("confidence must be a number, not boolean")
        if not isinstance(value, (int, float)):
            raise ValueError("confidence must be a number")
        return value

    @field_validator("incident_id", "diagnosis", "recommendation", "reasoning_summary")
    @classmethod
    def strip_and_check(cls, value: str, info: Any) -> str:
        text = value.strip()
        if not text:
            raise ValueError(f"{info.field_name} must not be empty")
        if any(ord(char) == 127 for char in text):
            raise ValueError(f"{info.field_name} contains a control character")
        return text

    @field_validator("proposed_params")
    @classmethod
    def validate_proposed_params(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is None:
            return None
        try:
            size = len(json.dumps(value, ensure_ascii=False).encode("utf-8"))
        except (TypeError, ValueError) as exc:
            raise ValueError("proposed_params must be JSON-serializable") from exc
        if size > 32768:
            raise ValueError("proposed_params must not exceed 32 KiB")
        return value


def validate_ai_output(
    payload: Any,
    *,
    expected_incident_id: str | None = None,
) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise AIValidationError("AI output must be a JSON object")
    try:
        model = AIDiagnosisOutput.model_validate(payload)
    except ValidationError as exc:
        errors = [
            {
                "path": ".".join(str(part) for part in error.get("loc", ())),
                "reason": error.get("msg", "invalid"),
            }
            for error in exc.errors()[:10]
        ]
        raise AIValidationError(
            "AI output failed local JSON Schema validation", details={"errors": errors}
        ) from exc
    if expected_incident_id is not None and model.incident_id != expected_incident_id:
        raise AIValidationError(
            "AI output incident_id does not match the requested incident",
            details={"expected": expected_incident_id},
        )
    return model.model_dump(mode="json", exclude_none=True)
