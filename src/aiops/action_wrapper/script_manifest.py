"""Machine-local manifest for scripts managed by the Action Wrapper.

The manifest maps existing operational scripts on a deployment host to
registered Actions without copying or rewriting the scripts. Paths may use
environment variable placeholders so a machine-specific manifest can stay
outside version control while the logical reference remains traceable.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from ..script_paths import ScriptManifestError, expand_script_path

ACTION_NAME_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_RISK_LEVELS = {"low", "medium", "high", "critical"}


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


@dataclass(frozen=True)
class ManifestScript:
    action: str
    script_path: Path
    reference: str
    sha256: str | None = None
    source: str | None = None
    category: str | None = None
    description: str | None = None
    timeout_seconds: float | None = None
    risk_level: str | None = None
    requires_human: bool | None = None
    auto_execute: bool | None = None
    read_only: bool | None = None
    deduplicate: bool | None = None
    free_text_fields: tuple[str, ...] | None = None
    schema: dict[str, Any] | None = None
    argv: tuple[Any, ...] | None = None
    rollback_action: str | None = None
    pre_check_action: str | None = None
    post_check_action: str | None = None


def _optional_bool(entry: dict[str, Any], key: str, action: str) -> bool | None:
    value = entry.get(key)
    if value is None:
        return None
    if not isinstance(value, bool):
        raise ScriptManifestError(f"manifest entry {action}: {key} must be a boolean")
    return value


def _validate_argv_item(item: Any, action: str) -> str | dict[str, str]:
    if isinstance(item, str):
        if not item or "\x00" in item:
            raise ScriptManifestError(f"manifest entry {action}: argv string is invalid")
        return item
    if not isinstance(item, dict):
        raise ScriptManifestError(f"manifest entry {action}: argv item must be a string or object")
    allowed = {"param", "flag", "when"}
    extra = set(item) - allowed
    if extra:
        raise ScriptManifestError(
            f"manifest entry {action}: unsupported argv keys: {', '.join(sorted(extra))}"
        )
    param = item.get("param")
    flag = item.get("flag")
    when = item.get("when")
    if param is not None and (not isinstance(param, str) or not param):
        raise ScriptManifestError(f"manifest entry {action}: argv param must be a string")
    if flag is not None and (not isinstance(flag, str) or not flag or "\x00" in flag):
        raise ScriptManifestError(f"manifest entry {action}: argv flag must be a string")
    if when is not None and (not isinstance(when, str) or not when):
        raise ScriptManifestError(f"manifest entry {action}: argv when must be a string")
    if when is not None and param is not None:
        raise ScriptManifestError(f"manifest entry {action}: argv item cannot combine when and param")
    if when is None and not param:
        raise ScriptManifestError(f"manifest entry {action}: argv object requires param or when")
    if when is not None and not isinstance(flag, str):
        raise ScriptManifestError(f"manifest entry {action}: argv when requires flag")
    return {key: value for key, value in item.items() if value is not None}


def _load_manifest_document(
    manifest_path: str | Path,
) -> tuple[Path, dict[str, Any]]:
    path = Path(manifest_path).expanduser().resolve()
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ScriptManifestError(f"unable to read script manifest {path}: {exc}") from exc
    try:
        document = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise ScriptManifestError(f"script manifest is not valid YAML: {exc}") from exc
    if not isinstance(document, dict):
        raise ScriptManifestError("script manifest root must be an object")
    if document.get("schema_version") != 1:
        raise ScriptManifestError("script manifest schema_version must be 1")
    return path, document


def load_script_manifest_roots(manifest_path: str | Path) -> list[str]:
    """Return optional default inventory scan roots declared by a manifest."""

    path, document = _load_manifest_document(manifest_path)
    raw_roots = document.get("roots")
    if raw_roots is None:
        return []
    if not isinstance(raw_roots, list):
        raise ScriptManifestError("script manifest roots must be a list of paths")
    roots: list[str] = []
    for raw_root in raw_roots:
        if not isinstance(raw_root, str) or not raw_root.strip():
            raise ScriptManifestError("script manifest roots entries must be non-empty strings")
        resolved = str(expand_script_path(raw_root, base_dir=path.parent))
        if resolved not in roots:
            roots.append(resolved)
    if len(roots) > 256:
        raise ScriptManifestError("script manifest roots may contain at most 256 entries")
    return roots


def load_script_manifest(manifest_path: str | Path) -> dict[str, ManifestScript]:
    path, document = _load_manifest_document(manifest_path)
    entries = document.get("scripts")
    if not isinstance(entries, list):
        raise ScriptManifestError("script manifest scripts must be a list")

    manifest: dict[str, ManifestScript] = {}
    base_dir = path.parent
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ScriptManifestError(f"manifest entry #{index} must be an object")
        action = entry.get("action")
        if not isinstance(action, str) or not ACTION_NAME_RE.fullmatch(action):
            raise ScriptManifestError(f"manifest entry #{index}: invalid action name")
        if action in manifest:
            raise ScriptManifestError(f"duplicate action in script manifest: {action}")
        script_path = expand_script_path(entry.get("script"), base_dir=base_dir)
        reference = entry.get("reference") or entry.get("source") or script_path.name
        if not isinstance(reference, str) or not reference.strip():
            raise ScriptManifestError(f"manifest entry {action}: reference must be a string")
        sha256 = entry.get("sha256")
        if sha256 is not None:
            if not isinstance(sha256, str) or not SHA256_RE.fullmatch(sha256.lower()):
                raise ScriptManifestError(f"manifest entry {action}: sha256 must be 64 hex characters")
            sha256 = sha256.lower()
        timeout = entry.get("timeout_seconds")
        if timeout is not None:
            if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
                raise ScriptManifestError(f"manifest entry {action}: timeout_seconds must be positive")
            timeout = float(timeout)
        risk_level = entry.get("risk_level")
        if risk_level is not None and risk_level not in _RISK_LEVELS:
            raise ScriptManifestError(f"manifest entry {action}: invalid risk_level")
        description = entry.get("description")
        if description is not None and not isinstance(description, str):
            raise ScriptManifestError(f"manifest entry {action}: description must be a string")
        source = entry.get("source")
        if source is not None and not isinstance(source, str):
            raise ScriptManifestError(f"manifest entry {action}: source must be a string")
        category = entry.get("category")
        if category is not None and not isinstance(category, str):
            raise ScriptManifestError(f"manifest entry {action}: category must be a string")
        free_text_fields = entry.get("free_text_fields")
        if free_text_fields is not None:
            if not isinstance(free_text_fields, list) or not all(
                isinstance(item, str) and item for item in free_text_fields
            ):
                raise ScriptManifestError(
                    f"manifest entry {action}: free_text_fields must be a list of strings"
                )
            free_text_fields = tuple(free_text_fields)
        schema = entry.get("schema")
        if schema is not None and not isinstance(schema, dict):
            raise ScriptManifestError(f"manifest entry {action}: schema must an object")
        argv = entry.get("argv")
        if argv is not None:
            if not isinstance(argv, list):
                raise ScriptManifestError(f"manifest entry {action}: argv must be a list")
            argv = tuple(_validate_argv_item(item, action) for item in argv)
        companion_fields: dict[str, str | None] = {}
        for field_name in (
            "rollback_action",
            "pre_check_action",
            "post_check_action",
        ):
            value = entry.get(field_name)
            if value is not None:
                if not isinstance(value, str) or not ACTION_NAME_RE.fullmatch(value):
                    raise ScriptManifestError(
                        f"manifest entry {action}: {field_name} must be a valid action name"
                    )
            companion_fields[field_name] = value

        script_entry = ManifestScript(
            action=action,
            script_path=script_path,
            reference=reference,
            sha256=sha256,
            source=source,
            category=category,
            description=description,
            timeout_seconds=timeout,
            risk_level=risk_level,
            requires_human=_optional_bool(entry, "requires_human", action),
            auto_execute=_optional_bool(entry, "auto_execute", action),
            read_only=_optional_bool(entry, "read_only", action),
            deduplicate=_optional_bool(entry, "deduplicate", action),
            free_text_fields=free_text_fields,
            schema=schema,
            argv=argv,
            **companion_fields,
        )
        if (
            (script_entry.risk_level or "medium") in {"high", "critical"}
            and script_entry.read_only is not True
            and not script_entry.rollback_action
        ):
            raise ScriptManifestError(
                f"manifest entry {action}: high/critical risk write action requires rollback_action"
            )
        manifest[action] = script_entry
    return manifest
