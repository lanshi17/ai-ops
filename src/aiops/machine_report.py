"""Build and optionally upload a combined machine script management report."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Sequence
from urllib.parse import quote

import httpx

from .machine_config import MachineConfigError, load_machine_registry
from .runtime_binding import audit_runtime_bindings_from_map, inventory_map_from_document
from .script_paths import ScriptManifestError
from .script_inventory import InventoryPolicyError, build_inventory
from .security import redact_text

EXIT_OK = 0
EXIT_ISSUES = 1
EXIT_USAGE = 2
MACHINE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")


class MachineReportError(ValueError):
    """Raised when report inputs or upload configuration are invalid."""


class UploadError(RuntimeError):
    def __init__(self, code: str, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


def _resolve_manifest(
    *,
    machine_id: str,
    manifest_path: str | Path | None,
    machine_registry_path: str | Path | None,
) -> str | None:
    if manifest_path:
        return str(Path(manifest_path).expanduser())
    if machine_registry_path:
        registry = load_machine_registry(machine_registry_path)
        machine = registry.get(machine_id)
        if machine is None:
            raise MachineConfigError(f"machine not found in registry: {machine_id}")
        if machine.manifest_path is None:
            raise MachineConfigError(
                f"machine {machine_id} has no manifest in the machine registry"
            )
        return str(machine.manifest_path)
    return None


def build_machine_report(
    *,
    machine_id: str,
    roots: Sequence[str | Path],
    manifest_path: str | Path | None = None,
    policy_path: str | Path | None = None,
    machine_registry_path: str | Path | None = None,
    max_depth: int = 3,
    runtime_audit: bool = True,
    unit_dirs: Sequence[str | Path] | None = None,
    cron_dirs: Sequence[str | Path] | None = None,
) -> dict[str, Any]:
    if not MACHINE_ID_RE.fullmatch(machine_id or ""):
        raise MachineReportError("machine_id must match ^[a-z0-9][a-z0-9_.-]{0,63}$")
    if not roots:
        raise MachineReportError("at least one root is required")
    resolved_manifest = _resolve_manifest(
        machine_id=machine_id,
        manifest_path=manifest_path,
        machine_registry_path=machine_registry_path,
    )
    inventory = build_inventory(
        roots=roots,
        manifest_path=resolved_manifest,
        policy_path=policy_path,
        machine_id=machine_id,
        max_depth=max_depth,
    )
    report = dict(inventory)
    report["inventory_ok"] = bool(inventory.get("ok"))
    if runtime_audit:
        status_map = inventory_map_from_document(inventory)
        runtime = audit_runtime_bindings_from_map(
            status_map,
            unit_dirs=unit_dirs,
            cron_dirs=cron_dirs,
            inventory_label=f"machine:{machine_id}",
        )
        report["runtime_bindings"] = runtime
        report["runtime_ok"] = bool(runtime["ok"])
    else:
        report["runtime_bindings"] = None
        report["runtime_ok"] = None
    report["ok"] = bool(
        report["inventory_ok"]
        and (report["runtime_ok"] is not False)
    )
    return report


def upload_machine_report(
    report: dict[str, Any],
    *,
    api_url: str,
    token: str,
    timeout: float = 15.0,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, Any]:
    if not token:
        raise MachineReportError("API token is empty")
    if timeout <= 0:
        raise MachineReportError("timeout must be positive")
    machine_id = report.get("machine_id")
    if not isinstance(machine_id, str) or not MACHINE_ID_RE.fullmatch(machine_id):
        raise MachineReportError("report machine_id is invalid")
    url = api_url.rstrip("/") + f"/api/v1/machines/{quote(machine_id, safe='')}/inventory"
    headers = {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token}",
    }
    try:
        with httpx.Client(
            transport=transport,
            timeout=timeout,
            trust_env=False,
        ) as client:
            response = client.post(url, json=report, headers=headers)
    except httpx.HTTPError as exc:
        raise MachineReportError(
            f"upload request failed: {type(exc).__name__}"
        ) from exc
    if response.status_code >= 400:
        code = "HTTP_ERROR"
        message = f"HTTP {response.status_code}"
        try:
            body = response.json()
        except ValueError:
            body = None
        if isinstance(body, dict):
            code = str(body.get("code") or code)
            message = str(body.get("message") or message)
        raise UploadError(
            code,
            redact_text(message, max_length=300),
            response.status_code,
        )
    try:
        body = response.json()
    except ValueError as exc:
        raise UploadError(
            "INVALID_RESPONSE",
            "upload response was not valid JSON",
            response.status_code,
        ) from exc
    if not isinstance(body, dict):
        raise UploadError(
            "INVALID_RESPONSE",
            "upload response must be a JSON object",
            response.status_code,
        )
    return body


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Build a read-only machine script inventory + systemd/cron runtime "
            "binding report and optionally upload it to the Incident API"
        )
    )
    parser.add_argument(
        "--machine-id",
        default=os.environ.get("AIOPS_MACHINE_ID") or None,
        help="Machine identifier (default: AIOPS_MACHINE_ID)",
    )
    parser.add_argument(
        "--machine-registry",
        default=os.environ.get("AIOPS_MACHINE_REGISTRY") or None,
        help="Machine registry YAML used to resolve the manifest (default: AIOPS_MACHINE_REGISTRY)",
    )
    parser.add_argument(
        "--manifest",
        default=os.environ.get("AIOPS_SCRIPT_MANIFEST") or None,
        help="Script manifest path (overrides registry manifest; default: AIOPS_SCRIPT_MANIFEST)",
    )
    parser.add_argument(
        "--policy",
        default=os.environ.get("AIOPS_SCRIPT_INVENTORY_POLICY") or None,
        help="Optional inventory exclusion policy YAML",
    )
    parser.add_argument(
        "--root",
        action="append",
        default=[],
        help="Directory or script path to scan; repeatable",
    )
    parser.add_argument("--max-depth", type=int, default=3, help="Maximum directory depth")
    parser.add_argument(
        "--no-runtime-audit",
        action="store_true",
        help="Skip systemd/cron runtime binding audit",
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
    parser.add_argument("--output", help="Write the full JSON report to this path")
    parser.add_argument(
        "--upload",
        action="store_true",
        help="Upload the report to /api/v1/machines/{machine_id}/inventory",
    )
    parser.add_argument(
        "--api-url",
        default=os.environ.get("AIOPS_INCIDENT_API_URL") or "http://127.0.0.1:8080",
        help="Incident API base URL (default: AIOPS_INCIDENT_API_URL or 127.0.0.1:8080)",
    )
    parser.add_argument(
        "--api-token-env",
        default="AIOPS_API_TOKEN",
        help="Environment variable name holding the Bearer token (default: AIOPS_API_TOKEN)",
    )
    parser.add_argument("--request-timeout", type=float, default=15.0)
    args = parser.parse_args(argv)

    def fail(message: str) -> int:
        sys.stdout.write(
            json.dumps({"ok": False, "error": message}, ensure_ascii=False) + "\n"
        )
        return EXIT_USAGE

    if not args.machine_id:
        return fail("--machine-id or AIOPS_MACHINE_ID is required")
    if not MACHINE_ID_RE.fullmatch(args.machine_id):
        return fail("machine_id must match ^[a-z0-9][a-z0-9_.-]{0,63}$")
    if args.max_depth < 0:
        return fail("--max-depth must be >= 0")
    if args.request_timeout <= 0:
        return fail("--request-timeout must be positive")
    roots = list(args.root)
    if not roots:
        roots = [
            item.strip()
            for item in os.environ.get("AIOPS_SCRIPT_ROOTS", "").split(",")
            if item.strip()
        ]
    if not roots:
        return fail("at least one --root or AIOPS_SCRIPT_ROOTS is required")
    if args.upload and not os.environ.get(args.api_token_env):
        return fail(
            f"environment variable {args.api_token_env} is required with --upload"
        )
    try:
        report = build_machine_report(
            machine_id=args.machine_id,
            roots=roots,
            manifest_path=args.manifest,
            policy_path=args.policy,
            machine_registry_path=args.machine_registry,
            max_depth=args.max_depth,
            runtime_audit=not args.no_runtime_audit,
            unit_dirs=args.unit_dir or None,
            cron_dirs=args.cron_dir or None,
        )
    except (
        MachineConfigError,
        MachineReportError,
        InventoryPolicyError,
        ScriptManifestError,
        FileNotFoundError,
        OSError,
    ) as exc:
        return fail(str(exc))

    rendered = json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    if args.output:
        output_path = Path(args.output).expanduser()
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(rendered, encoding="utf-8")

    if not args.upload:
        sys.stdout.write(rendered)
        return EXIT_OK if report["ok"] else EXIT_ISSUES

    token = os.environ.get(args.api_token_env) or ""
    try:
        upload = upload_machine_report(
            report,
            api_url=args.api_url,
            token=token,
            timeout=args.request_timeout,
        )
    except UploadError as exc:
        sys.stdout.write(
            json.dumps(
                {
                    "ok": False,
                    "machine_id": args.machine_id,
                    "report_ok": report["ok"],
                    "uploaded": False,
                    "error": {
                        "code": exc.code,
                        "message": exc.message,
                        "status_code": exc.status_code,
                    },
                },
                ensure_ascii=False,
            )
            + "\n"
        )
        return EXIT_ISSUES
    except MachineReportError as exc:
        return fail(str(exc))

    sys.stdout.write(
        json.dumps(
            {
                "ok": bool(report["ok"]),
                "machine_id": args.machine_id,
                "report_ok": bool(report["ok"]),
                "inventory_ok": bool(report["inventory_ok"]),
                "runtime_ok": report["runtime_ok"],
                "uploaded": True,
                "upload": {
                    "inventory_summary": upload.get("inventory_summary"),
                    "latest_inventory": upload.get("latest_inventory"),
                },
                "report": report,
            },
            ensure_ascii=False,
            sort_keys=True,
        )
        + "\n"
    )
    return EXIT_OK if report["ok"] else EXIT_ISSUES


if __name__ == "__main__":
    raise SystemExit(main())
