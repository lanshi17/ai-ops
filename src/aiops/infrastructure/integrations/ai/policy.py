"""Local risk/whitelist policy for untrusted AI recommendations."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from jsonschema import Draft202012Validator

from aiops.infrastructure.execution.action_wrapper.registry import ActionDefinition, ActionRegistry, build_default_registry
from aiops.infrastructure.config import Settings
from aiops.domain.errors import ApiError
from aiops.infrastructure.security import redact_data
from aiops.infrastructure.integrations.ai.schema import AIValidationError, validate_ai_output

RISK_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


@dataclass
class PolicyResult:
    output: dict[str, Any]
    risk_level: str
    require_human: bool
    auto_executable: bool
    action: ActionDefinition
    reasons: list[str]
    ai_risk_level: str
    ai_require_human: bool

    def metadata(self) -> dict[str, Any]:
        return {
            "risk_level": self.risk_level,
            "require_human": self.require_human,
            "auto_executable": self.auto_executable,
            "ai_risk_level": self.ai_risk_level,
            "ai_require_human": self.ai_require_human,
            "action_risk_level": self.action.risk_level,
            "action_requires_human": self.action.requires_human,
            "action_auto_execute": self.action.auto_execute,
            "reasons": list(self.reasons),
        }


def review_ai_output(
    payload: dict[str, Any],
    *,
    registry: ActionRegistry | None = None,
    settings: Settings | None = None,
    expected_incident_id: str | None = None,
) -> PolicyResult:
    try:
        validated = validate_ai_output(payload, expected_incident_id=expected_incident_id)
    except AIValidationError as exc:
        raise ApiError("AI_INVALID_OUTPUT", exc.message, details=exc.details) from exc
    validated = redact_data(validated)
    reg = registry or build_default_registry(settings)
    action = reg.get(validated["proposed_action"])
    if action is None:
        raise ApiError(
            "AI_UNKNOWN_ACTION",
            "AI proposed an action that is not in the local action registry",
            details={"proposed_action": validated["proposed_action"]},
        )
    params = validated.get("proposed_params")
    if params is not None:
        errors = sorted(
            Draft202012Validator(action.schema).iter_errors(params),
            key=lambda item: list(item.path),
        )
        if errors:
            first = errors[0]
            raise ApiError(
                "AI_INVALID_OUTPUT",
                "AI proposed_params failed local Action schema validation",
                details={
                    "path": ".".join(str(part) for part in first.path),
                    "reason": first.message[:300],
                },
            )
    reasons: list[str] = []
    ai_risk = validated["risk_level"]
    action_risk = action.risk_level
    final_risk = ai_risk if RISK_ORDER[ai_risk] >= RISK_ORDER[action_risk] else action_risk
    if final_risk != ai_risk:
        reasons.append("local action policy escalated risk_level")
    elif action_risk == ai_risk:
        reasons.append("local action policy confirmed risk_level")
    ai_require_human = bool(validated["require_human"])
    require_human = (
        ai_require_human
        or bool(action.requires_human)
        or final_risk != "low"
        or not action.auto_execute
    )
    if require_human and not ai_require_human:
        reasons.append("local policy requires human approval")
    if action.requires_human:
        reasons.append("action registry marks requires_human")
    auto_executable = (
        final_risk == "low"
        and not require_human
        and action.auto_execute
        and not action.requires_human
    )
    if not auto_executable:
        reasons.append("action is not auto-executable without human approval")
    validated["risk_level"] = final_risk
    validated["require_human"] = require_human
    return PolicyResult(
        output=validated,
        risk_level=final_risk,
        require_human=require_human,
        auto_executable=auto_executable,
        action=action,
        reasons=reasons,
        ai_risk_level=ai_risk,
        ai_require_human=ai_require_human,
    )
