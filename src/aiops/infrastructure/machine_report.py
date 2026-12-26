"""Build and optionally upload a combined machine script management report."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Sequence
from urllib.parse import quote

import httpx

from aiops.infrastructure.machine_config import MachineConfigError, load_machine_registry
from aiops.infrastructure.runtime_binding import audit_runtime_bindings_from_map, inventory_map_from_document
from aiops.infrastructure.script_paths import ScriptManifestError
from aiops.infrastructure.script_inventory import InventoryPolicyError, build_inventory
from aiops.infrastructure.secret_scan import scan_report_scripts
from aiops.infrastructure.security import redact_text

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


def _audit_fingerprint(key: str) -> str:
    return "script-audit-" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]


def build_audit_incidents(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Translate actionable machine report findings into IncidentCreate payloads."""

    machine_id = report.get("machine_id")
    if not isinstance(machine_id, str) or not MACHINE_ID_RE.fullmatch(machine_id):
        raise MachineReportError("report machine_id is invalid")
    generated_at = report.get("generated_at") if isinstance(report.get("generated_at"), str) else None
    incidents: list[dict[str, Any]] = []

    def add(
        key: str,
        *,
        severity: str,
        alert_name: str,
        alert: dict[str, Any],
    ) -> None:
        payload: dict[str, Any] = {
            "source": "script-audit",
            "service": "script-management",
            "target": machine_id,
            "machine_id": machine_id,
            "severity": severity,
            "fingerprint": _audit_fingerprint(key),
            "alert": {
                "alert_name": alert_name,
                "machine_id": machine_id,
                "report_generated_at": generated_at,
                **alert,
            },
        }
        if generated_at:
            payload["occurred_at"] = generated_at
        incidents.append(payload)

    runtime = report.get("runtime_bindings")
    if isinstance(runtime, dict):
        for reference in runtime.get("uncovered_references", []):
            if not isinstance(reference, dict):
                continue
            classification = str(reference.get("inventory_classification") or "unknown")
            path = str(reference.get("script_path_candidate") or "")
            source_type = str(reference.get("source_type") or "unknown")
            locator = str(reference.get("unit") or reference.get("file") or "")
            key = "|".join(
                [
                    "runtime",
                    machine_id,
                    source_type,
                    locator,
                    path,
                    classification,
                ]
            )
            add(
                key,
                severity=(
                    "high"
                    if classification in {"managed_drift", "script_not_in_inventory"}
                    else "medium"
                ),
                alert_name="ScriptRuntimeReferenceUncovered",
                alert={
                    "kind": "runtime_binding_uncovered",
                    "classification": classification,
                    "path": path,
                    "source_type": source_type,
                    "locator": locator,
                    "directive": reference.get("directive"),
                    "recommended_action": (
                        "Review the systemd/cron reference and remediate or record an "
                        "owner-approved disposition; this audit did not modify the host."
                    ),
                },
            )

    for entry in report.get("manifest_scripts", []):
        if not isinstance(entry, dict):
            continue
        status = entry.get("status")
        if status not in {"drift", "missing", "unreadable"}:
            continue
        action = str(entry.get("action") or "")
        path = str(entry.get("path") or "")
        key = "|".join(["manifest", machine_id, action, path, str(status)])
        add(
            key,
            severity="high",
            alert_name="ScriptManifestIntegrityFailure",
            alert={
                "kind": "manifest_integrity",
                "status": status,
                "action": action,
                "path": path,
                "reference": entry.get("reference"),
                "expected_sha256": entry.get("expected_sha256"),
                "actual_sha256": entry.get("actual_sha256"),
                "recommended_action": (
                    "Review script integrity, update the manifest only after approval, "
                    "and block execution until resolved."
                ),
            },
        )

    security_groups: dict[str, dict[str, Any]] = {}
    for item in report.get("scripts", []):
        if not isinstance(item, dict) or item.get("status") != "ignored":
            continue
        category = item.get("policy_category")
        if category not in {"security_blocked", "runtime_drift"}:
            continue
        path = str(item.get("path") or "")
        reason = item.get("policy_reason") or ""
        if category == "security_blocked":
            group = str(item.get("sha256") or path)
            bucket = security_groups.setdefault(
                group,
                {
                    "paths": set(),
                    "reason": reason,
                    "sha256": item.get("sha256"),
                },
            )
            bucket["paths"].add(path)
            if reason and not bucket["reason"]:
                bucket["reason"] = reason
            continue
        key = "|".join(["policy", machine_id, category, path])
        add(
            key,
            severity="medium",
            alert_name="ScriptRuntimeDrift",
            alert={
                "kind": "runtime_drift",
                "category": category,
                "path": path,
                "reason": reason,
                "recommended_action": (
                    "Review the installed script drift and approved canonical path; "
                    "remediation requires owner approval."
                ),
            },
        )

    for group_key in sorted(security_groups):
        bucket = security_groups[group_key]
        paths = sorted(bucket["paths"])
        key = "|".join(["policy", machine_id, "security_blocked", group_key])
        add(
            key,
            severity="high",
            alert_name="ScriptSecurityBlocked",
            alert={
                "kind": "security_blocked",
                "category": "security_blocked",
                "paths": paths,
                "sha256": bucket["sha256"],
                "reason": str(bucket["reason"])[:500],
                "recommended_action": (
                    "Rotate/remove hardcoded credentials and review all copies; do not "
                    "onboard or execute until an owner-approved remediation is verified."
                ),
            },
        )

    scan = report.get("secret_scan")
    if isinstance(scan, dict):
        blocked_paths = {
            str(item.get("path"))
            for item in report.get("scripts", [])
            if isinstance(item, dict)
            and item.get("status") == "ignored"
            and item.get("policy_category") == "security_blocked"
        }
        secret_groups: dict[str, list[dict[str, Any]]] = {}
        for finding in scan.get("findings", []):
            if not isinstance(finding, dict):
                continue
            path = str(finding.get("path") or "")
            if not path or path in blocked_paths:
                continue
            secret_groups.setdefault(path, []).append(
                {
                    "line": finding.get("line"),
                    "kind": finding.get("kind"),
                    "key": finding.get("key"),
                    "severity": finding.get("severity"),
                    "fingerprint": finding.get("fingerprint"),
                }
            )
        for path in sorted(secret_groups):
            key = "|".join(["secret-scan", machine_id, path])
            add(
                key,
                severity="high",
                alert_name="ScriptSecretFinding",
                alert={
                    "kind": "inline_secret_finding",
                    "path": path,
                    "findings": secret_groups[path],
                    "recommended_action": (
                        "Rotate the exposed credential, move it to an approved secret "
                        "store/env reference, and review all copies before onboarding."
                    ),
                },
            )
    return incidents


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


def _manifest_roots(manifest_path: str | Path) -> list[str]:
    from aiops.infrastructure.execution.action_wrapper.script_manifest import load_script_manifest_roots

    return load_script_manifest_roots(manifest_path)


def build_machine_report(
    *,
    machine_id: str,
    roots: Sequence[str | Path],
    manifest_path: str | Path | None = None,
    policy_path: str | Path | None = None,
    host_catalog_path: str | Path | None = None,
    machine_registry_path: str | Path | None = None,
    max_depth: int = 3,
    runtime_audit: bool = True,
    unit_dirs: Sequence[str | Path] | None = None,
    cron_dirs: Sequence[str | Path] | None = None,
    secret_scan: bool = False,
) -> dict[str, Any]:
    if not MACHINE_ID_RE.fullmatch(machine_id or ""):
        raise MachineReportError("machine_id must match ^[a-z0-9][a-z0-9_.-]{0,63}$")
    if host_catalog_path:
        from aiops.infrastructure.host_catalog import load_host_catalog

        catalog = load_host_catalog(catalog_path=host_catalog_path)
        if not roots:
            roots = catalog.roots
        resolved_manifest = str(catalog.source_path)
        resolved_catalog: str | None = str(catalog.source_path)
        action_entries = catalog.actions
    else:
        resolved_catalog = None
        action_entries = {}
        resolved_manifest = _resolve_manifest(
            machine_id=machine_id,
            manifest_path=manifest_path,
            machine_registry_path=machine_registry_path,
        )
    if not roots and resolved_manifest:
        roots = _manifest_roots(resolved_manifest)
    if not roots:
        raise MachineReportError(
            "at least one root is required (--root, AIOPS_SCRIPT_ROOTS or manifest roots)"
        )
    inventory = build_inventory(
        roots=roots,
        manifest_path=None if resolved_catalog else resolved_manifest,
        policy_path=None if resolved_catalog else policy_path,
        catalog_path=resolved_catalog,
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
    if secret_scan:
        scan = scan_report_scripts(report)
        report["secret_scan"] = scan
        report["secret_ok"] = bool(scan["ok"])
    else:
        report["secret_scan"] = None
        report["secret_ok"] = None
    action_catalog: list[dict[str, Any]] = []
    action_catalog_error: str | None = None
    if resolved_manifest:
        try:
            from dataclasses import replace

            from aiops.infrastructure.execution.action_wrapper.registry import build_default_registry
            from aiops.infrastructure.config import Settings

            if resolved_catalog:
                manifest_entries = action_entries
                settings = replace(
                    Settings(),
                    host_catalog=str(resolved_catalog),
                    script_manifest=None,
                )
            else:
                from aiops.infrastructure.execution.action_wrapper.script_manifest import load_script_manifest

                manifest_entries = load_script_manifest(resolved_manifest)
                settings = replace(Settings(), script_manifest=str(resolved_manifest))
            registry = build_default_registry(settings)
            for action_name in sorted(manifest_entries):
                definition = registry.get(action_name)
                if definition is None:
                    continue
                metadata = definition.metadata()
                metadata["machine_id"] = machine_id
                metadata["manifest_reference"] = manifest_entries[action_name].reference
                action_catalog.append(metadata)
        except (ScriptManifestError, OSError, ValueError, TypeError) as exc:
            action_catalog = []
            action_catalog_error = type(exc).__name__
    report["action_catalog"] = action_catalog
    report["action_catalog_error"] = action_catalog_error
    report["ok"] = bool(
        report["inventory_ok"]
        and (report["runtime_ok"] is not False)
        and (report["secret_ok"] is not False)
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


def emit_machine_incidents(
    incidents: list[dict[str, Any]],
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
    url = api_url.rstrip("/") + "/api/v1/incidents"
    headers = {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token}",
    }
    created = 0
    deduplicated = 0
    items: list[dict[str, Any]] = []
    try:
        with httpx.Client(
            transport=transport,
            timeout=timeout,
            trust_env=False,
        ) as client:
            for incident in incidents:
                response = client.post(url, json=incident, headers=headers)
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
                        "incident response was not valid JSON",
                        response.status_code,
                    ) from exc
                if not isinstance(body, dict):
                    raise UploadError(
                        "INVALID_RESPONSE",
                        "incident response must be a JSON object",
                        response.status_code,
                    )
                is_created = response.status_code == 201
                if is_created:
                    created += 1
                else:
                    deduplicated += 1
                items.append(
                    {
                        "incident_id": body.get("incident_id"),
                        "fingerprint": body.get("fingerprint") or incident.get("fingerprint"),
                        "status": body.get("status"),
                        "severity": body.get("severity") or incident.get("severity"),
                        "created": is_created,
                        "deduplicated": not is_created,
                    }
                )
    except httpx.HTTPError as exc:
        raise MachineReportError(
            f"incident request failed: {type(exc).__name__}"
        ) from exc
    return {
        "total": len(incidents),
        "created": created,
        "deduplicated": deduplicated,
        "items": items,
    }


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
        "--host-catalog",
        default=os.environ.get("AIOPS_HOST_CATALOG") or None,
        help="Optional unified host catalog YAML (overrides --manifest/--policy)",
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
        "--secret-scan",
        action="store_true",
        help="Scan inventory scripts for inline credential literals (masked metadata only)",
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
        "--emit-incidents",
        action="store_true",
        help=(
            "Create/deduplicate Incidents for actionable findings after a successful "
            "--upload"
        ),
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
    if args.upload and not os.environ.get(args.api_token_env):
        return fail(
            f"environment variable {args.api_token_env} is required with --upload"
        )
    if args.emit_incidents and not args.upload:
        return fail("--emit-incidents requires --upload")
    try:
        report = build_machine_report(
            machine_id=args.machine_id,
            roots=roots,
            manifest_path=None if args.host_catalog else args.manifest,
            policy_path=None if args.host_catalog else args.policy,
            host_catalog_path=args.host_catalog,
            machine_registry_path=args.machine_registry,
            max_depth=args.max_depth,
            runtime_audit=not args.no_runtime_audit,
            secret_scan=args.secret_scan,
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

    incident_result: dict[str, Any] | None = None
    if args.emit_incidents:
        try:
            incident_payloads = build_audit_incidents(report)
            incident_result = emit_machine_incidents(
                incident_payloads,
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
                        "uploaded": True,
                        "incidents_uploaded": False,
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

    output_payload: dict[str, Any] = {
        "ok": bool(report["ok"]),
        "machine_id": args.machine_id,
        "report_ok": bool(report["ok"]),
        "inventory_ok": bool(report["inventory_ok"]),
        "runtime_ok": report["runtime_ok"],
        "secret_ok": report["secret_ok"],
        "uploaded": True,
        "upload": {
            "inventory_summary": upload.get("inventory_summary"),
            "latest_inventory": upload.get("latest_inventory"),
            "snapshot_id": upload.get("snapshot_id"),
            "inventory_changes": upload.get("inventory_changes"),
        },
        "report": report,
    }
    if incident_result is not None:
        output_payload["incidents"] = incident_result
    sys.stdout.write(
        json.dumps(
            output_payload,
            ensure_ascii=False,
            sort_keys=True,
        )
        + "\n"
    )
    return EXIT_OK if report["ok"] else EXIT_ISSUES


if __name__ == "__main__":
    raise SystemExit(main())
