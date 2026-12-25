"""Inventory screening policy parser shared by catalog and inventory."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml


class InventoryPolicyError(ValueError):
    """Raised when an inventory screening policy file is invalid."""


def parse_inventory_policy_entries(
    entries: Any, *, label: str = "inventory policy"
) -> list[dict[str, str]]:
    if not isinstance(entries, list):
        raise InventoryPolicyError(f"{label} exclude must be a list")
    rules: list[dict[str, str]] = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise InventoryPolicyError(f"{label} entry #{index} must be an object")
        pattern = entry.get("pattern")
        category = entry.get("category", "ignored")
        reason = entry.get("reason", "")
        if not isinstance(pattern, str) or not pattern.strip():
            raise InventoryPolicyError(
                f"{label} entry #{index} pattern must be a non-empty string"
            )
        if not isinstance(category, str) or not category.strip():
            raise InventoryPolicyError(
                f"{label} entry #{index} category must be a non-empty string"
            )
        if not isinstance(reason, str):
            raise InventoryPolicyError(f"{label} entry #{index} reason must be a string")
        rules.append(
            {
                "pattern": os.path.expanduser(pattern),
                "category": category,
                "reason": reason,
            }
        )
    return rules


def load_inventory_policy(policy_path: str | Path) -> tuple[str, list[dict[str, str]]]:
    path = Path(policy_path).expanduser().resolve()
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise InventoryPolicyError(f"unable to read inventory policy {path}: {exc}") from exc
    try:
        document = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise InventoryPolicyError(f"inventory policy is not valid YAML: {exc}") from exc
    if not isinstance(document, dict) or document.get("schema_version") != 1:
        raise InventoryPolicyError("inventory policy schema_version must be 1")
    return str(path), parse_inventory_policy_entries(document.get("exclude", []))


