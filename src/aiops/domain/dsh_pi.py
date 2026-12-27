"""Shared dsh-pi permission mode constants."""

from __future__ import annotations

DSH_PI_PERMISSION_MODES = (
    "read-only",
    "workspace-write",
    "danger-full-access",
)
DEFAULT_DSH_PI_PERMISSION_MODE = "workspace-write"


def normalize_dsh_pi_permission_mode(
    value: object, *, default: str = DEFAULT_DSH_PI_PERMISSION_MODE
) -> str:
    text = str(value or "").strip()
    if text in DSH_PI_PERMISSION_MODES:
        return text
    return default
