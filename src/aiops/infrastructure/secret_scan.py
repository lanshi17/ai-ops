"""Read-only masked scanner for inline credentials in operational scripts."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Iterable, Sequence

from aiops.infrastructure.script_inventory import InventoryPolicyError, build_inventory

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2
MAX_FILE_BYTES = 2_000_000
SENSITIVE_KEY = (
    r"(?:api[_-]?token|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|"
    r"auth[_-]?token|token|client[_-]?secret|secret|password|passwd|"
    r"cookie[_-]?secret|session[_-]?secret|private[_-]?key)"
)
QUOTED_ASSIGN_RE = re.compile(
    rf"""(?i)\b(?P<key>{SENSITIVE_KEY})\b\s*(?::=|=(?!=)|:)\s*"""
    r"""(?P<quote>["'`])(?P<value>[^"'`\n]{8,})(?P=quote)"""
)
UNQUOTED_ASSIGN_RE = re.compile(
    rf"""(?i)^\s*(?:export\s+|const\s+|let\s+|var\s+|readonly\s+)?"""
    rf"""(?P<key>{SENSITIVE_KEY})\s*=\s*(?P<value>[A-Za-z0-9_./+=-]{{12,}})\s*(?:#.*)?$"""
)
KNOWN_TOKEN_RE = re.compile(
    r"(?i)\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|"
    r"gho_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_-]{16,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16})\b"
)
NON_SECRET_MARKERS = (
    "os.environ",
    "process.env",
    "import.meta.env",
    "getenv",
    "${",
    "$(",
    "replace_with",
    "example",
    "placeholder",
    "changeme",
    "dummy",
    "none",
    "null",
    "true",
    "false",
)


class SecretScanError(ValueError):
    """Raised when scanner inputs are invalid."""


def _looks_like_literal_secret(value: str) -> bool:
    text = value.strip()
    if len(text) < 8:
        return False
    if any(char.isspace() for char in text):
        return False
    if text.startswith(("$", "<", "{", "%(")):
        return False
    lowered = text.lower()
    if any(marker in lowered for marker in NON_SECRET_MARKERS):
        return False
    if set(text) == {"*"} or set(text) == {"x"}:
        return False
    return True


def _fingerprint(path: str, line: int, kind: str, key: str) -> str:
    material = f"{path}:{line}:{kind}:{key}".encode("utf-8")
    return "secret-scan-" + hashlib.sha256(material).hexdigest()[:24]


def _finding(path: str, line: int, kind: str, key: str) -> dict[str, Any]:
    normalized_key = key.strip().lower()
    return {
        "path": path,
        "line": int(line),
        "kind": kind,
        "key": normalized_key,
        "severity": "high",
        "fingerprint": _fingerprint(path, line, kind, normalized_key),
    }


def scan_script_text(text: str, path: str) -> list[dict[str, Any]]:
    """Return masked findings for a script text; matched values are never kept."""

    findings: list[dict[str, Any]] = []
    seen: set[tuple[int, str, str]] = set()
    for line_number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//")):
            continue
        line_keys: set[tuple[str, str]] = set()
        for match in QUOTED_ASSIGN_RE.finditer(line):
            if match.start() > 0 and line[match.start() - 1] in "?&/":
                continue
            key = match.group("key").lower()
            if not _looks_like_literal_secret(match.group("value")):
                continue
            marker = (line_number, "sensitive_assignment", key)
            if marker not in seen:
                seen.add(marker)
                line_keys.add(("sensitive_assignment", key))
                findings.append(_finding(path, line_number, "sensitive_assignment", key))
        unquoted = UNQUOTED_ASSIGN_RE.match(line)
        if unquoted:
            key = unquoted.group("key").lower()
            if _looks_like_literal_secret(unquoted.group("value")):
                marker = (line_number, "sensitive_assignment", key)
                if marker not in seen:
                    seen.add(marker)
                    line_keys.add(("sensitive_assignment", key))
                    findings.append(
                        _finding(path, line_number, "sensitive_assignment", key)
                    )
        if line_keys:
            continue
        if KNOWN_TOKEN_RE.search(line):
            marker = (line_number, "known_token_prefix", "token_prefix")
            if marker not in seen:
                seen.add(marker)
                findings.append(
                    _finding(path, line_number, "known_token_prefix", "token_prefix")
                )
    return findings


def scan_paths(paths: Iterable[str | Path]) -> dict[str, Any]:
    unique_paths: list[Path] = []
    seen_paths: set[str] = set()
    for raw in paths:
        path = Path(str(raw)).expanduser()
        try:
            resolved = str(path.resolve())
        except OSError:
            resolved = str(path)
        if resolved in seen_paths:
            continue
        seen_paths.add(resolved)
        unique_paths.append(path)

    findings: list[dict[str, Any]] = []
    unreadable: list[dict[str, str]] = []
    scanned = 0
    for path in sorted(unique_paths, key=lambda item: str(item)):
        if not path.exists():
            unreadable.append({"path": str(path), "error_type": "FileNotFoundError"})
            continue
        try:
            size = path.stat().st_size
            if size > MAX_FILE_BYTES:
                unreadable.append({"path": str(path), "error_type": "FileTooLarge"})
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            unreadable.append({"path": str(path), "error_type": type(exc).__name__})
            continue
        scanned += 1
        findings.extend(scan_script_text(text, str(path.resolve())))

    findings.sort(key=lambda item: (item["path"], item["line"], item["kind"], item["key"]))
    return {
        "schema_version": 1,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "scanned_files": scanned,
        "findings_count": len(findings),
        "findings": findings,
        "unreadable": unreadable,
        "counts_by_severity": dict(
            sorted(Counter(item["severity"] for item in findings).items())
        ),
        "counts_by_kind": dict(sorted(Counter(item["kind"] for item in findings).items())),
        "ok": len(findings) == 0,
    }


def scan_report_scripts(report: dict[str, Any]) -> dict[str, Any]:
    paths: list[str] = []
    for list_key in ("scripts", "manifest_scripts"):
        entries = report.get(list_key)
        if not isinstance(entries, list):
            continue
        for item in entries:
            if isinstance(item, dict) and isinstance(item.get("path"), str):
                paths.append(item["path"])
    return scan_paths(paths)


def _paths_from_inventory_file(inventory_path: str | Path) -> list[str]:
    path = Path(inventory_path).expanduser().resolve()
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise SecretScanError(f"unable to read inventory JSON {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise SecretScanError(f"inventory JSON is invalid: {exc}") from exc
    if not isinstance(document, dict):
        raise SecretScanError("inventory JSON root must be an object")
    paths: list[str] = []
    for list_key in ("scripts", "manifest_scripts"):
        entries = document.get(list_key)
        if not isinstance(entries, list):
            if list_key == "scripts":
                raise SecretScanError("inventory JSON is missing scripts list")
            continue
        for item in entries:
            if isinstance(item, dict) and isinstance(item.get("path"), str):
                paths.append(item["path"])
    return paths


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Scan operational scripts for inline credential literals and emit "
            "masked metadata only (never secret values)"
        )
    )
    parser.add_argument("--inventory", help="Inventory/report JSON providing script paths")
    parser.add_argument(
        "--root",
        action="append",
        default=[],
        help="Directory or script path to scan; repeatable",
    )
    parser.add_argument("--max-depth", type=int, default=3)
    parser.add_argument("--output", help="Write the masked JSON report to this path")
    args = parser.parse_args(argv)

    def fail(message: str) -> int:
        sys.stdout.write(
            json.dumps({"ok": False, "error": message}, ensure_ascii=False) + "\n"
        )
        return EXIT_USAGE

    if not args.inventory and not args.root:
        return fail("--inventory or --root is required")
    if args.max_depth < 0:
        return fail("--max-depth must be >= 0")
    paths: list[str] = []
    try:
        if args.inventory:
            paths.extend(_paths_from_inventory_file(args.inventory))
        if args.root:
            inventory = build_inventory(
                roots=args.root,
                max_depth=args.max_depth,
            )
            paths.extend(
                str(item["path"])
                for item in inventory.get("scripts", [])
                if isinstance(item, dict) and isinstance(item.get("path"), str)
            )
    except (SecretScanError, InventoryPolicyError, FileNotFoundError, OSError, ValueError) as exc:
        return fail(str(exc))
    report = scan_paths(paths)
    rendered = json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    if args.output:
        output_path = Path(args.output).expanduser()
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return EXIT_OK if report["ok"] else EXIT_FINDINGS


if __name__ == "__main__":
    raise SystemExit(main())
