"""Declarative deterministic Runbook routing rules (loaded from YAML/JSON)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator

from aiops.infrastructure.execution.action_wrapper.registry import ActionDefinition, ActionRegistry
from aiops.infrastructure.security import redact_text


class RunbookRuleError(ValueError):
    """Raised when a configured runbook rule file is invalid."""


def load_runbook_rules(path: str | None) -> list[dict[str, Any]]:
    """Load and validate runbook rules; missing path yields no rules."""

    if not path:
        return []
    file_path = Path(path)
    if not file_path.is_file():
        return []
    raw = file_path.read_text(encoding="utf-8")
    try:
        if file_path.suffix.lower() in {".json"}:
            document = json.loads(raw)
        else:
            document = yaml.safe_load(raw)
    except (ValueError, yaml.YAMLError) as exc:
        raise RunbookRuleError("runbook rules file is not valid YAML/JSON") from exc
    if isinstance(document, dict):
        rules = document.get("rules", [])
    elif isinstance(document, list):
        rules = document
    else:
        raise RunbookRuleError("runbook rules must be a list or {'rules': [...]} object")
    if not isinstance(rules, list):
        raise RunbookRuleError("runbook rules must be a list")
    cleaned: list[dict[str, Any]] = []
    for index, item in enumerate(rules):
        if not isinstance(item, dict):
            raise RunbookRuleError(f"runbook rule #{index} must be an object")
        name = str(item.get("name") or f"rule-{index}").strip()
        action = str(item.get("action") or "").strip()
        if not action:
            raise RunbookRuleError(f"runbook rule #{index} requires an action")
        match = item.get("match")
        if match is None:
            match = {}
        if not isinstance(match, dict):
            raise RunbookRuleError(f"runbook rule #{index} match must be an object")
        labels = match.get("labels", {})
        if labels is None:
            labels = {}
        if not isinstance(labels, dict):
            raise RunbookRuleError(f"runbook rule #{index} match.labels must be an object")
        params = item.get("params", {})
        if params is None:
            params = {}
        if not isinstance(params, dict):
            raise RunbookRuleError(f"runbook rule #{index} params must be an object")
        target = item.get("target")
        if target is not None:
            target = str(target).strip() or None
        cleaned.append(
            {
                "name": name[:128],
                "enabled": bool(item.get("enabled", True)),
                "match": {
                    "source": _opt_lower(match.get("source")),
                    "alert_name": _opt_text(match.get("alert_name")),
                    "service": _opt_text(match.get("service")),
                    "target": _opt_text(match.get("target")),
                    "severity": _opt_lower(match.get("severity")),
                    "machine_id": _opt_lower(match.get("machine_id")),
                    "labels": {
                        str(key): str(value) for key, value in labels.items()
                    },
                },
                "action": action,
                "params": params,
                "target": target,
            }
        )
    return cleaned


def _opt_text(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _opt_lower(value: Any) -> str | None:
    text = _opt_text(value)
    return text.lower() if text else None


def match_runbook_rule(
    rules: list[dict[str, Any]],
    *,
    source: str,
    service: str,
    target: str,
    severity: str,
    machine_id: str | None,
    alert: dict[str, Any],
) -> dict[str, Any] | None:
    """Return the first matching enabled rule for a normalized alert."""

    labels = alert.get("labels") if isinstance(alert.get("labels"), dict) else {}
    alert_name = alert.get("alert_name")
    for rule in rules:
        if not rule.get("enabled", True):
            continue
        match = rule.get("match") or {}
        if match.get("source") and match["source"] != source:
            continue
        if match.get("service") and match["service"] != service:
            continue
        if match.get("target") and match["target"] != target:
            continue
        if match.get("severity") and match["severity"] != severity:
            continue
        if match.get("machine_id") and match["machine_id"] != (machine_id or ""):
            continue
        if match.get("alert_name") and match["alert_name"] != alert_name:
            continue
        expected_labels = match.get("labels") or {}
        if any(str(labels.get(key)) != value for key, value in expected_labels.items()):
            continue
        return rule
    return None


def validate_runbook_action(
    rule: dict[str, Any], registry: ActionRegistry
) -> ActionDefinition | None:
    """Return the action definition when the rule may be auto-dispatched safely."""

    action = rule.get("action")
    if not isinstance(action, str):
        return None
    definition = registry.get(action)
    if definition is None:
        return None
    if definition.read_only or definition.name == "notify.send":
        return None
    if definition.requires_human or not definition.auto_execute:
        return None
    params = rule.get("params") if isinstance(rule.get("params"), dict) else {}
    validator = Draft202012Validator(definition.schema)
    if not validator.is_valid(params):
        return None
    return definition


def safe_rule_error(exc: Exception) -> str:
    return redact_text(f"{type(exc).__name__}: {exc}", max_length=300)
