"""Audit systemd/cron script references against the managed script inventory."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Sequence

DEFAULT_UNIT_DIRS = (
    "/etc/systemd/system",
    "/usr/lib/systemd/system",
    "~/.config/systemd/user",
)
DEFAULT_CRON_DIRS = (
    "/etc/cron.d",
    "/etc/cron.daily",
    "/etc/cron.weekly",
    "/etc/cron.monthly",
)
SYSTEM_BINARY_PREFIXES = ("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/")
LOCAL_SCRIPT_PREFIXES = (
    "/home/",
    "/root/",
    "/tmp/",
    "/usr/local/",
    "/mnt/data/",
    "/opt/",
    "/srv/",
)
SCRIPT_SUFFIXES = {".sh", ".bash", ".zsh", ".py", ".mjs"}
EXEC_RE = re.compile(r"^\s*(ExecStart|ExecStop|ExecReload)\s*=\s*(.*)$")


def _is_path_candidate(token: str) -> bool:
    if not token.startswith("/"):
        return False
    if token.startswith(SYSTEM_BINARY_PREFIXES):
        return False
    return token.startswith(LOCAL_SCRIPT_PREFIXES)


def _looks_like_script(path: Path) -> bool:
    if path.suffix.lower() in SCRIPT_SUFFIXES:
        return True
    if path.suffix == "" and path.is_file() and path.stat().st_size < 100_000:
        try:
            with path.open("rb") as handle:
                return handle.read(2) == b"#!"
        except OSError:
            return False
    return False


def inventory_map_from_document(document: dict[str, Any]) -> dict[str, str]:
    scripts = document.get("scripts")
    if not isinstance(scripts, list):
        raise ValueError("inventory JSON is missing scripts list")
    mapping: dict[str, str] = {}
    for item in scripts:
        if isinstance(item, dict) and isinstance(item.get("path"), str):
            mapping[item["path"]] = str(item.get("status") or "unknown")
    manifest_scripts = document.get("manifest_scripts")
    if isinstance(manifest_scripts, list):
        manifest_status = {
            "ok": "managed",
            "unverified": "managed",
            "drift": "managed_drift",
            "missing": "missing_path",
            "unreadable": "unreadable",
        }
        for item in manifest_scripts:
            if not isinstance(item, dict) or not isinstance(item.get("path"), str):
                continue
            status = str(item.get("status") or "unknown")
            mapping[item["path"]] = manifest_status.get(status, status)
    return mapping


def _load_inventory_map(path: Path) -> dict[str, str]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"unable to read inventory JSON {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"inventory JSON is invalid: {exc}") from exc
    if not isinstance(document, dict):
        raise ValueError("inventory JSON root must be an object")
    return inventory_map_from_document(document)


def _collect_references(
    unit_dirs: Sequence[str | Path] | None,
    cron_dirs: Sequence[str | Path] | None,
) -> list[dict[str, Any]]:
    references: list[dict[str, Any]] = []
    for raw_dir in unit_dirs if unit_dirs is not None else DEFAULT_UNIT_DIRS:
        directory = Path(os.path.expanduser(str(raw_dir)))
        if not directory.is_dir():
            continue
        for unit in sorted(directory.glob("*.service")):
            try:
                lines = unit.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            for line in lines:
                match = EXEC_RE.match(line)
                if not match:
                    continue
                command = re.sub(r"^[-@:+!]+\s*", "", match.group(2).strip())
                tokens = command.split()
                if not tokens:
                    continue
                path_candidates = [
                    token.split(";")[0]
                    for token in tokens[:3]
                    if _is_path_candidate(token.split(";")[0])
                ]
                for candidate in path_candidates[:1]:
                    references.append(
                        {
                            "source_type": "systemd",
                            "unit": str(unit),
                            "directive": match.group(1),
                            "executable": tokens[0],
                            "script_path_candidate": candidate,
                            "exists": Path(candidate).exists(),
                        }
                    )
    for raw_dir in cron_dirs if cron_dirs is not None else DEFAULT_CRON_DIRS:
        directory = Path(os.path.expanduser(str(raw_dir)))
        if not directory.is_dir():
            continue
        for cron_file in sorted(directory.iterdir()):
            if not cron_file.is_file() or cron_file.is_symlink():
                continue
            try:
                lines = cron_file.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            for line in lines:
                if not line.strip() or line.lstrip().startswith("#"):
                    continue
                for token in line.split():
                    if not _is_path_candidate(token):
                        continue
                    if not (
                        token.endswith(tuple(SCRIPT_SUFFIXES))
                        or "/bin/" in token
                        or "/sbin/" in token
                    ):
                        continue
                    references.append(
                        {
                            "source_type": "cron",
                            "file": str(cron_file),
                            "script_path_candidate": token,
                            "exists": Path(token).exists(),
                        }
                    )
    return references


def _classify(reference: dict[str, Any], inventory: dict[str, str]) -> str:
    path_text = reference["script_path_candidate"]
    path = Path(path_text)
    if not path.exists():
        return "missing_path"
    if path.is_symlink():
        target_path = path.resolve()
        target = str(target_path)
        if "/uv/tools/" in target or "/.local/share/uv/tools/" in target:
            return "symlink_external_tool"
        if target_path.is_file() and not _looks_like_script(target_path):
            return "symlink_external_tool"
        return "symlink_other"
    if path_text in inventory:
        status = inventory[path_text]
        return {
            "managed": "managed",
            "ignored": "policy_ignored",
            "duplicate": "duplicate",
            "unmanaged": "unmanaged",
        }.get(status, status)
    if path.is_file() and _looks_like_script(path):
        return "script_not_in_inventory"
    return "binary_or_non_script"


def audit_runtime_bindings(
    *,
    inventory_path: str | Path,
    unit_dirs: Sequence[str | Path] | None = None,
    cron_dirs: Sequence[str | Path] | None = None,
) -> dict[str, Any]:
    inventory_file = Path(inventory_path).expanduser().resolve()
    inventory = _load_inventory_map(inventory_file)
    return audit_runtime_bindings_from_map(
        inventory,
        unit_dirs=unit_dirs,
        cron_dirs=cron_dirs,
        inventory_label=str(inventory_file),
    )


def audit_runtime_bindings_from_map(
    inventory: dict[str, str],
    *,
    unit_dirs: Sequence[str | Path] | None = None,
    cron_dirs: Sequence[str | Path] | None = None,
    inventory_label: str = "<inline>",
) -> dict[str, Any]:
    references = _collect_references(unit_dirs, cron_dirs)
    seen: dict[tuple[str, str], dict[str, Any]] = {}
    for reference in references:
        reference["inventory_classification"] = _classify(reference, inventory)
        key = (reference["source_type"], reference["script_path_candidate"])
        if key not in seen:
            seen[key] = reference
    deduped = sorted(
        seen.values(),
        key=lambda item: (item["script_path_candidate"], item["source_type"]),
    )
    uncovered = [
        item
        for item in deduped
        if item["inventory_classification"]
        in {
            "script_not_in_inventory",
            "missing_path",
            "symlink_other",
            "unmanaged",
            "managed_drift",
            "managed_unverified",
            "managed_invalid",
            "unreadable",
        }
    ]
    return {
        "schema_version": 1,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "inventory": inventory_label,
        "references_count": len(deduped),
        "classification_counts": dict(
            sorted(Counter(item["inventory_classification"] for item in deduped).items())
        ),
        "uncovered_references": uncovered,
        "references": deduped,
        "ok": len(uncovered) == 0,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit systemd/cron local script references against the script inventory"
    )
    parser.add_argument(
        "--inventory",
        default=os.environ.get("AIOPS_SCRIPT_INVENTORY_PATH") or None,
        help="Policy-resolved inventory JSON path (default: AIOPS_SCRIPT_INVENTORY_PATH)",
    )
    parser.add_argument(
        "--unit-dir",
        action="append",
        default=[],
        help="systemd unit directory to inspect; repeatable",
    )
    parser.add_argument(
        "--cron-dir",
        action="append",
        default=[],
        help="cron directory to inspect; repeatable",
    )
    parser.add_argument("--output", help="Write JSON report to this path as well")
    args = parser.parse_args(argv)
    if not args.inventory:
        sys.stderr.write(
            "error: --inventory or AIOPS_SCRIPT_INVENTORY_PATH is required\n"
        )
        return 2
    try:
        report = audit_runtime_bindings(
            inventory_path=args.inventory,
            unit_dirs=args.unit_dir or None,
            cron_dirs=args.cron_dir or None,
        )
    except (ValueError, OSError) as exc:
        sys.stdout.write(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False) + "\n")
        return 2
    rendered = json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    if args.output:
        output = Path(args.output).expanduser()
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
