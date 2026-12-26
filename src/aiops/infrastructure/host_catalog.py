"""Unified host catalog: scan roots, registered Actions, and ignored patterns."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from aiops.infrastructure.execution.action_wrapper.script_manifest import ManifestScript, parse_script_manifest_document, parse_script_manifest_roots, load_script_manifest, load_script_manifest_roots
from aiops.infrastructure.script_policy import load_inventory_policy, parse_inventory_policy_entries
from aiops.infrastructure.script_paths import ScriptManifestError


CATALOG_KEYS = {
    "schema_version",
    "roots",
    "actions",
    "scripts",
    "ignored",
    "exclude",
    "version",
    "metadata",
}


@dataclass(frozen=True)
class HostCatalog:
    source_path: Path
    roots: list[str]
    actions: dict[str, ManifestScript]
    ignored: list[dict[str, str]]


def _load_catalog_document(path: Path) -> dict[str, Any]:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ScriptManifestError(f"unable to read host catalog {path}: {exc}") from exc
    try:
        document = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise ScriptManifestError(f"host catalog is not valid YAML: {exc}") from exc
    if not isinstance(document, dict):
        raise ScriptManifestError("host catalog root must be an object")
    if document.get("schema_version") != 1:
        raise ScriptManifestError("host catalog schema_version must be 1")
    unknown = set(document) - CATALOG_KEYS
    if unknown:
        raise ScriptManifestError(
            f"host catalog contains unknown fields: {', '.join(sorted(unknown))}"
        )
    if "actions" in document and "scripts" in document:
        raise ScriptManifestError("host catalog must not define both actions and scripts")
    if "ignored" in document and "exclude" in document:
        raise ScriptManifestError("host catalog must not define both ignored and exclude")
    return document


def load_host_catalog(
    *,
    catalog_path: str | Path | None = None,
    manifest_path: str | Path | None = None,
    policy_path: str | Path | None = None,
) -> HostCatalog:
    """Load a unified catalog, or compose the legacy manifest/policy pair."""

    if catalog_path is not None:
        path = Path(catalog_path).expanduser().resolve()
        document = _load_catalog_document(path)
        actions_document = {"scripts": document.get("actions", document.get("scripts", []))}
        actions = parse_script_manifest_document(
            actions_document,
            base_dir=path.parent,
        )
        ignored_entries = document.get("ignored", document.get("exclude", []))
        if ignored_entries is None:
            ignored_entries = []
        ignored = parse_inventory_policy_entries(
            ignored_entries, label="host catalog"
        )
        return HostCatalog(
            source_path=path,
            roots=parse_script_manifest_roots(
                document.get("roots"), base_dir=path.parent, label="host catalog"
            ),
            actions=actions,
            ignored=ignored,
        )
    roots: list[str] = []
    actions: dict[str, ManifestScript] = {}
    ignored: list[dict[str, str]] = []
    source_path: Path | None = None
    if manifest_path is not None:
        manifest = Path(manifest_path).expanduser().resolve()
        source_path = manifest
        roots = load_script_manifest_roots(manifest)
        actions = load_script_manifest(manifest)
    if policy_path is not None:
        policy = Path(policy_path).expanduser().resolve()
        if source_path is None:
            source_path = policy
        _, ignored = load_inventory_policy(policy)
    if source_path is None:
        raise ScriptManifestError(
            "host catalog requires catalog_path or manifest_path/policy_path"
        )
    return HostCatalog(
        source_path=source_path,
        roots=roots,
        actions=actions,
        ignored=ignored,
    )
