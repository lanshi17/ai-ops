"""Shared path expansion helpers for machine-local script manifests."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

_ENV_PATTERN = re.compile(
    r"\$\{(?P<braced>[A-Za-z_][A-Za-z0-9_]*)(?::-(?P<default>[^}]*))?\}"
    r"|\$(?P<plain>[A-Za-z_][A-Za-z0-9_]*)"
)


class ScriptManifestError(ValueError):
    """Raised when a script manifest is missing required fields or invalid."""


def expand_script_path(value: Any, *, base_dir: Path | None = None) -> Path:
    if not isinstance(value, str) or not value.strip():
        raise ScriptManifestError("script path must be a non-empty string")
    unresolved: list[str] = []

    def replace(match: re.Match[str]) -> str:
        name = match.group("braced") or match.group("plain")
        resolved = os.environ.get(name)
        if resolved is None or resolved == "":
            default = match.group("default")
            if default is not None:
                return default
            unresolved.append(name)
            return match.group(0)
        return resolved

    expanded = _ENV_PATTERN.sub(replace, value)
    if unresolved:
        names = ", ".join(sorted(set(unresolved)))
        raise ScriptManifestError(f"unresolved environment variable(s) in script path: {names}")
    expanded = os.path.expanduser(expanded)
    path = Path(expanded)
    if not path.is_absolute():
        path = (base_dir if base_dir is not None else Path.cwd()) / path
    return path.resolve()
