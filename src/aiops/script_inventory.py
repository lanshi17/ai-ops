"""Inventory and integrity verification for scattered operational scripts.

The scanner is read-only: it records script paths, sizes and SHA-256 digests,
compares them with the configured Action Wrapper manifest, and reports
duplicates and unmanaged candidates. It never executes discovered scripts.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Iterable, Sequence

import yaml

from .action_wrapper.script_manifest import (
    ScriptManifestError,
    expand_script_path,
    file_sha256,
    load_script_manifest,
    load_script_manifest_roots,
)

SCRIPT_SUFFIXES = {".sh", ".bash", ".zsh", ".py", ".mjs"}
EXCLUDED_DIR_NAMES = {
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".gauntlet",
    ".ai-ops-log",
    ".logs",
    ".cache",
    "tests",
    "test",
    "vendor",
}


class InventoryPolicyError(ValueError):
    """Raised when an inventory screening policy file is invalid."""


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
    entries = document.get("exclude", [])
    if not isinstance(entries, list):
        raise InventoryPolicyError("inventory policy exclude must be a list")
    rules: list[dict[str, str]] = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise InventoryPolicyError(f"inventory policy entry #{index} must be an object")
        pattern = entry.get("pattern")
        category = entry.get("category", "ignored")
        reason = entry.get("reason", "")
        if not isinstance(pattern, str) or not pattern.strip():
            raise InventoryPolicyError(
                f"inventory policy entry #{index} pattern must be a non-empty string"
            )
        if not isinstance(category, str) or not category.strip():
            raise InventoryPolicyError(
                f"inventory policy entry #{index} category must be a non-empty string"
            )
        if not isinstance(reason, str):
            raise InventoryPolicyError(f"inventory policy entry #{index} reason must be a string")
        rules.append(
            {
                "pattern": os.path.expanduser(pattern),
                "category": category,
                "reason": reason,
            }
        )
    return str(path), rules


def _match_policy(path: str, rules: list[dict[str, str]]) -> dict[str, str] | None:
    for rule in rules:
        if fnmatch.fnmatchcase(path, rule["pattern"]):
            return rule
    return None


def _is_candidate(path: Path) -> bool:
    suffix = path.suffix.lower()
    if suffix in SCRIPT_SUFFIXES:
        return True
    if suffix == "" and os.access(path, os.X_OK):
        try:
            with open(path, "rb") as handle:
                return handle.read(2) == b"#!"
        except OSError:
            return False
    return False


def _iter_candidates(root: Path, max_depth: int) -> Iterable[Path]:
    if root.is_file():
        if _is_candidate(root):
            yield root
        return
    if not root.is_dir():
        raise FileNotFoundError(f"script root does not exist: {root}")
    for dirpath, dirnames, filenames in os.walk(root):
        current = Path(dirpath)
        depth = len(current.relative_to(root).parts)
        if depth >= max_depth:
            dirnames[:] = []
        else:
            dirnames[:] = sorted(
                name
                for name in dirnames
                if name not in EXCLUDED_DIR_NAMES and not name.startswith(".")
            )
        for filename in sorted(filenames):
            candidate = current / filename
            if candidate.is_symlink() or not candidate.is_file():
                continue
            if _is_candidate(candidate):
                yield candidate


def build_inventory(
    *,
    roots: Sequence[str | Path],
    manifest_path: str | Path | None = None,
    policy_path: str | Path | None = None,
    machine_id: str | None = None,
    max_depth: int = 3,
) -> dict[str, Any]:
    manifest_entries: dict[str, Any] = {}
    resolved_manifest_path: str | None = None
    if manifest_path:
        manifest_path_obj = Path(manifest_path).expanduser().resolve()
        resolved_manifest_path = str(manifest_path_obj)
        manifest_entries = load_script_manifest(manifest_path_obj)
    resolved_policy_path: str | None = None
    policy_rules: list[dict[str, str]] = []
    if policy_path:
        resolved_policy_path, policy_rules = load_inventory_policy(policy_path)

    manifest_results: list[dict[str, Any]] = []
    manifest_by_path: dict[str, dict[str, Any]] = {}
    manifest_failures = 0
    for action, entry in manifest_entries.items():
        path = entry.script_path
        result: dict[str, Any] = {
            "action": action,
            "reference": entry.reference,
            "source": entry.source,
            "category": entry.category,
            "path": str(path),
            "expected_sha256": entry.sha256,
            "actual_sha256": None,
            "status": "missing",
        }
        if path.is_file():
            try:
                actual = file_sha256(path)
            except OSError:
                result["status"] = "unreadable"
            else:
                result["actual_sha256"] = actual
                if entry.sha256 is None:
                    result["status"] = "unverified"
                elif actual == entry.sha256:
                    result["status"] = "ok"
                else:
                    result["status"] = "drift"
        if result["status"] not in {"ok", "unverified"}:
            manifest_failures += 1
        manifest_results.append(result)
        manifest_by_path[str(path)] = result

    scanned: list[dict[str, Any]] = []
    unreadable: list[dict[str, Any]] = []
    seen_paths: set[str] = set()
    for raw_root in roots:
        root = expand_script_path(str(raw_root))
        for candidate in _iter_candidates(root, max_depth):
            resolved = str(candidate.resolve())
            if resolved in seen_paths:
                continue
            seen_paths.add(resolved)
            try:
                digest = file_sha256(candidate)
                size = candidate.stat().st_size
            except OSError as exc:
                entry: dict[str, Any] = {"path": resolved, "error": type(exc).__name__}
                policy_match = _match_policy(resolved, policy_rules)
                if policy_match is not None:
                    entry["policy_category"] = policy_match["category"]
                    entry["policy_reason"] = policy_match["reason"]
                unreadable.append(entry)
                continue
            scanned.append(
                {
                    "path": resolved,
                    "size": size,
                    "sha256": digest,
                    "executable": os.access(candidate, os.X_OK),
                }
            )

    by_digest: dict[str, list[dict[str, Any]]] = {}
    for item in scanned:
        by_digest.setdefault(item["sha256"], []).append(item)
    for item in scanned:
        manifest_item = manifest_by_path.get(item["path"])
        if manifest_item is not None:
            item["managed_action"] = manifest_item["action"]
            item["manifest_status"] = manifest_item["status"]
            if manifest_item["status"] == "ok":
                item["status"] = "managed"
            elif manifest_item["status"] == "drift":
                item["status"] = "managed_drift"
            elif manifest_item["status"] == "unverified":
                item["status"] = "managed_unverified"
            else:
                item["status"] = "managed_invalid"
        else:
            policy_match = _match_policy(item["path"], policy_rules)
            if policy_match is not None:
                item["status"] = "ignored"
                item["policy_category"] = policy_match["category"]
                item["policy_reason"] = policy_match["reason"]
            elif len(by_digest[item["sha256"]]) > 1:
                item["status"] = "duplicate"
            else:
                item["status"] = "unmanaged"
        item["duplicate_count"] = len(by_digest[item["sha256"]])

    classified_by_path = {item["path"]: item for item in scanned}
    duplicate_groups: list[dict[str, Any]] = []
    unreviewed_duplicate_groups = 0
    for digest, entries in sorted(by_digest.items()):
        if len(entries) <= 1:
            continue
        paths = sorted(entry["path"] for entry in entries)
        managed_paths: list[str] = []
        dispositioned_paths: list[dict[str, Any]] = []
        unreviewed_paths: list[str] = []
        for path in paths:
            item = classified_by_path[path]
            if item["status"] == "managed":
                managed_paths.append(path)
            elif item["status"] == "duplicate":
                unreviewed_paths.append(path)
            else:
                dispositioned_paths.append(
                    {
                        "path": path,
                        "status": item["status"],
                        "policy_category": item.get("policy_category"),
                    }
                )
        if unreviewed_paths:
            unreviewed_duplicate_groups += 1
        duplicate_groups.append(
            {
                "sha256": digest,
                "paths": paths,
                "managed_paths": managed_paths,
                "dispositioned_paths": dispositioned_paths,
                "unreviewed_paths": unreviewed_paths,
            }
        )

    counts: dict[str, int] = {
        "scanned": len(scanned),
        "managed": sum(1 for item in scanned if item["status"] == "managed"),
        "managed_drift": sum(1 for item in scanned if item["status"] == "managed_drift"),
        "managed_unverified": sum(
            1 for item in scanned if item["status"] == "managed_unverified"
        ),
        "duplicate": sum(1 for item in scanned if item["status"] == "duplicate"),
        "ignored": sum(1 for item in scanned if item["status"] == "ignored"),
        "unmanaged": sum(1 for item in scanned if item["status"] == "unmanaged"),
        "unreadable": len(unreadable),
        "duplicate_groups": len(duplicate_groups),
        "unreviewed_duplicate_groups": unreviewed_duplicate_groups,
        "manifest_ok": sum(1 for item in manifest_results if item["status"] == "ok"),
        "manifest_unverified": sum(
            1 for item in manifest_results if item["status"] == "unverified"
        ),
        "manifest_drift": sum(1 for item in manifest_results if item["status"] == "drift"),
        "manifest_missing": sum(1 for item in manifest_results if item["status"] == "missing"),
        "manifest_unreadable": sum(
            1 for item in manifest_results if item["status"] == "unreadable"
        ),
    }
    policy_categories: dict[str, int] = {}
    for item in scanned:
        if item["status"] == "ignored":
            category = item.get("policy_category", "ignored")
            policy_categories[category] = policy_categories.get(category, 0) + 1
    unreadable_policy_categories: dict[str, int] = {}
    for item in unreadable:
        category = item.get("policy_category")
        if category:
            unreadable_policy_categories[category] = (
                unreadable_policy_categories.get(category, 0) + 1
            )
    return {
        "schema_version": 1,
        "machine_id": machine_id,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "manifest": resolved_manifest_path,
        "policy": resolved_policy_path,
        "policy_rule_count": len(policy_rules),
        "roots": [str(expand_script_path(str(root))) for root in roots],
        "counts": counts,
        "policy_categories": dict(sorted(policy_categories.items())),
        "unreadable_policy_categories": dict(sorted(unreadable_policy_categories.items())),
        "manifest_scripts": manifest_results,
        "duplicate_groups": duplicate_groups,
        "scripts": sorted(scanned, key=lambda item: item["path"]),
        "unreadable": sorted(unreadable, key=lambda item: item["path"]),
        "ok": manifest_failures == 0,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Inventory scattered operational scripts and verify manifest integrity"
    )
    parser.add_argument(
        "--manifest",
        default=os.environ.get("AIOPS_SCRIPT_MANIFEST") or None,
        help="Action Wrapper script manifest path (default: AIOPS_SCRIPT_MANIFEST)",
    )
    parser.add_argument(
        "--policy",
        default=os.environ.get("AIOPS_SCRIPT_INVENTORY_POLICY") or None,
        help="Optional inventory exclusion policy YAML (default: AIOPS_SCRIPT_INVENTORY_POLICY)",
    )
    parser.add_argument(
        "--machine-id",
        default=os.environ.get("AIOPS_MACHINE_ID") or None,
        help="Machine identifier included in the report for central upload",
    )
    parser.add_argument(
        "--root",
        action="append",
        default=[],
        help="Directory or script path to scan; repeatable",
    )
    parser.add_argument("--max-depth", type=int, default=3, help="Maximum directory depth")
    parser.add_argument("--output", help="Write the JSON inventory to this path as well")
    args = parser.parse_args(argv)

    roots = list(args.root)
    if not roots:
        roots = [
            item.strip()
            for item in os.environ.get("AIOPS_SCRIPT_ROOTS", "").split(",")
            if item.strip()
        ]
    if not roots and args.manifest:
        try:
            roots = load_script_manifest_roots(args.manifest)
        except ScriptManifestError as exc:
            sys.stdout.write(
                json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False) + "\n"
            )
            return 2
    if not roots:
        sys.stderr.write(
            "error: at least one --root, AIOPS_SCRIPT_ROOTS or manifest roots is required\n"
        )
        return 2
    if args.max_depth < 0:
        sys.stderr.write("error: --max-depth must be >= 0\n")
        return 2
    try:
        inventory = build_inventory(
            roots=roots,
            manifest_path=args.manifest,
            policy_path=args.policy,
            machine_id=args.machine_id,
            max_depth=args.max_depth,
        )
    except (ScriptManifestError, InventoryPolicyError, FileNotFoundError, OSError) as exc:
        sys.stdout.write(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False) + "\n")
        return 2
    rendered = json.dumps(inventory, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    if args.output:
        output_path = Path(args.output).expanduser()
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return 0 if inventory["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
