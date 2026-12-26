"""Container-friendly local agent loop for report upload and heartbeat."""

from __future__ import annotations

import argparse
import json
import math
import os
import signal
import sys
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Sequence

from aiops.infrastructure.machine_config import MachineConfigError
from aiops.workers.machine_heartbeat import send_machine_heartbeat
from aiops.infrastructure.machine_report import MACHINE_ID_RE, MachineReportError, UploadError, build_audit_incidents, build_machine_report, emit_machine_incidents, upload_machine_report
from aiops.infrastructure.script_inventory import InventoryPolicyError
from aiops.infrastructure.script_paths import ScriptManifestError
from aiops.infrastructure.security import redact_text

EXIT_OK = 0
EXIT_RUNTIME = 1
EXIT_USAGE = 2


class AgentConfigError(ValueError):
    """Raised when agent container environment/arguments are invalid."""


@dataclass(frozen=True)
class AgentConfig:
    machine_id: str
    api_url: str
    token_env: str
    manifest_path: str | None
    policy_path: str | None
    machine_registry: str | None
    report_interval: float
    heartbeat_interval: float
    request_timeout: float
    host_catalog_path: str | None = None


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    value = raw.strip().lower()
    if value in {"1", "true", "yes", "on"}:
        return True
    if value in {"0", "false", "no", "off"}:
        return False
    raise AgentConfigError(f"{name} must be a boolean-like value")


def _positive_interval(raw: str | float, name: str) -> float:
    try:
        value = float(raw)
    except (TypeError, ValueError) as exc:
        raise AgentConfigError(f"{name} must be a positive number") from exc
    if not math.isfinite(value) or value <= 0:
        raise AgentConfigError(f"{name} must be a positive number")
    return value


def _clean_optional(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise AgentConfigError("agent path options must be strings")
    text = value.strip()
    return text or None


def load_config(args: argparse.Namespace) -> AgentConfig:
    machine_id = (args.machine_id or os.environ.get("AIOPS_MACHINE_ID") or "").strip()
    if not MACHINE_ID_RE.fullmatch(machine_id):
        raise AgentConfigError("machine_id is required and must match ^[a-z0-9][a-z0-9_.-]{0,63}$")
    api_url = (args.api_url or os.environ.get("AIOPS_INCIDENT_API_URL") or "").strip()
    if not api_url or api_url.startswith("--"):
        raise AgentConfigError("AIOPS_INCIDENT_API_URL or --api-url is required")
    token_env = (args.api_token_env or "AIOPS_API_TOKEN").strip()
    if not token_env:
        raise AgentConfigError("--api-token-env must be non-empty")
    manifest_path = _clean_optional(
        args.manifest
        if args.manifest is not None
        else os.environ.get("AIOPS_SCRIPT_MANIFEST")
    )
    policy_path = _clean_optional(
        args.policy
        if args.policy is not None
        else os.environ.get("AIOPS_SCRIPT_INVENTORY_POLICY")
    )
    host_catalog_path = _clean_optional(
        args.host_catalog
        if args.host_catalog is not None
        else os.environ.get("AIOPS_HOST_CATALOG")
    )
    machine_registry = _clean_optional(
        args.machine_registry
        if args.machine_registry is not None
        else os.environ.get("AIOPS_MACHINE_REGISTRY")
    )
    report_interval = _positive_interval(
        args.report_interval
        if args.report_interval is not None
        else os.environ.get("AIOPS_AGENT_REPORT_INTERVAL_SECONDS", "1800"),
        "AIOPS_AGENT_REPORT_INTERVAL_SECONDS",
    )
    heartbeat_interval = _positive_interval(
        args.heartbeat_interval
        if args.heartbeat_interval is not None
        else os.environ.get("AIOPS_AGENT_HEARTBEAT_INTERVAL_SECONDS", "120"),
        "AIOPS_AGENT_HEARTBEAT_INTERVAL_SECONDS",
    )
    request_timeout = _positive_interval(
        args.request_timeout
        if args.request_timeout is not None
        else os.environ.get("AIOPS_AGENT_REQUEST_TIMEOUT_SECONDS", "15"),
        "AIOPS_AGENT_REQUEST_TIMEOUT_SECONDS",
    )
    if not os.environ.get(token_env):
        raise AgentConfigError(f"environment variable {token_env} is required")
    return AgentConfig(
        machine_id=machine_id,
        api_url=api_url.rstrip("/"),
        token_env=token_env,
        manifest_path=manifest_path,
        policy_path=policy_path,
        host_catalog_path=host_catalog_path,
        machine_registry=machine_registry,
        report_interval=report_interval,
        heartbeat_interval=heartbeat_interval,
        request_timeout=request_timeout,
    )


def _emit(event: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(event, ensure_ascii=False, sort_keys=True) + "\n")
    sys.stdout.flush()


def _safe_message(message: str, token: str) -> str:
    text = redact_text(str(message), max_length=300)
    if token:
        text = text.replace(token, "[REDACTED]")
    return text


def _token(config: AgentConfig) -> str:
    token = os.environ.get(config.token_env) or ""
    if not token:
        raise AgentConfigError(f"environment variable {config.token_env} is required")
    return token


def _fail_event(
    event: str,
    config: AgentConfig,
    *,
    code: str,
    message: str,
    status_code: int | None = None,
) -> None:
    token = os.environ.get(config.token_env) or ""
    error: dict[str, Any] = {
        "code": code,
        "message": _safe_message(message, token),
    }
    if status_code is not None:
        error["status_code"] = status_code
    _emit(
        {
            "event": event,
            "machine_id": config.machine_id,
            "ok": False,
            "error": error,
        }
    )


def run_report_cycle(config: AgentConfig) -> int:
    try:
        token = _token(config)
        report = build_machine_report(
            machine_id=config.machine_id,
            roots=[],
            manifest_path=config.manifest_path,
            policy_path=config.policy_path,
            host_catalog_path=config.host_catalog_path,
            machine_registry_path=config.machine_registry,
            secret_scan=True,
        )
        upload = upload_machine_report(
            report,
            api_url=config.api_url,
            token=token,
            timeout=config.request_timeout,
        )
        incident_result = emit_machine_incidents(
            build_audit_incidents(report),
            api_url=config.api_url,
            token=token,
            timeout=config.request_timeout,
        )
    except UploadError as exc:
        _fail_event(
            "report_error",
            config,
            code=exc.code,
            message=exc.message,
            status_code=exc.status_code,
        )
        return EXIT_RUNTIME
    except (
        AgentConfigError,
        MachineConfigError,
        MachineReportError,
        InventoryPolicyError,
        ScriptManifestError,
        FileNotFoundError,
        OSError,
        ValueError,
    ) as exc:
        _fail_event(
            "report_error",
            config,
            code="REPORT_ERROR",
            message=str(exc),
        )
        return EXIT_RUNTIME

    counts = report.get("counts") if isinstance(report.get("counts"), dict) else {}
    changes = upload.get("inventory_changes")
    _emit(
        {
            "event": "report",
            "machine_id": config.machine_id,
            "ok": bool(report.get("ok")),
            "inventory_ok": bool(report.get("inventory_ok")),
            "runtime_ok": report.get("runtime_ok"),
            "masked_scan_ok": report.get("secret_ok"),
            "counts": {
                key: counts.get(key)
                for key in (
                    "scanned",
                    "managed",
                    "ignored",
                    "duplicate",
                    "unmanaged",
                    "unreadable",
                    "manifest_ok",
                    "duplicate_groups",
                    "unreviewed_duplicate_groups",
                )
            },
            "action_catalog_count": len(report.get("action_catalog", [])),
            "runtime_uncovered_count": len(
                (report.get("runtime_bindings") or {}).get("uncovered_references", [])
            ),
            "masked_findings_count": (
                report.get("secret_scan") or {}
            ).get("findings_count"),
            "snapshot_id": upload.get("snapshot_id"),
            "inventory_changes": (
                changes.get("summary") if isinstance(changes, dict) else None
            ),
            "uploaded": True,
            "incidents": {
                key: incident_result.get(key)
                for key in ("total", "created", "deduplicated")
            },
        }
    )
    return EXIT_OK


def run_heartbeat_cycle(config: AgentConfig) -> int:
    try:
        body = send_machine_heartbeat(
            config.machine_id,
            api_url=config.api_url,
            token=_token(config),
            timeout=config.request_timeout,
        )
    except UploadError as exc:
        _fail_event(
            "heartbeat_error",
            config,
            code=exc.code,
            message=exc.message,
            status_code=exc.status_code,
        )
        return EXIT_RUNTIME
    except (AgentConfigError, MachineReportError, ValueError) as exc:
        _fail_event(
            "heartbeat_error",
            config,
            code="HEARTBEAT_ERROR",
            message=str(exc),
        )
        return EXIT_RUNTIME
    _emit(
        {
            "event": "heartbeat",
            "machine_id": body.get("machine_id") or config.machine_id,
            "ok": True,
            "status": body.get("status"),
            "last_seen_at": body.get("last_seen_at"),
        }
    )
    return EXIT_OK


def run_once(config: AgentConfig) -> int:
    report_code = run_report_cycle(config)
    heartbeat_code = run_heartbeat_cycle(config)
    return EXIT_OK if report_code == EXIT_OK and heartbeat_code == EXIT_OK else EXIT_RUNTIME


def run_daemon(
    config: AgentConfig,
    *,
    stop_event: Any | None = None,
    clock: Callable[[], float] = time.monotonic,
    on_report: Callable[[AgentConfig], int] = run_report_cycle,
    on_heartbeat: Callable[[AgentConfig], int] = run_heartbeat_cycle,
) -> int:
    event = stop_event or threading.Event()
    if on_report(config) != EXIT_OK:
        return EXIT_RUNTIME
    if on_heartbeat(config) != EXIT_OK:
        return EXIT_RUNTIME
    next_report = clock() + config.report_interval
    next_heartbeat = clock() + config.heartbeat_interval
    while not event.is_set():
        now = clock()
        due = min(next_report, next_heartbeat)
        if due > now:
            if event.wait(due - now):
                break
            continue
        if next_heartbeat <= now:
            if on_heartbeat(config) != EXIT_OK:
                return EXIT_RUNTIME
            next_heartbeat = clock() + config.heartbeat_interval
        if not event.is_set() and next_report <= now:
            if on_report(config) != EXIT_OK:
                return EXIT_RUNTIME
            next_report = clock() + config.report_interval
    return EXIT_OK


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Local container agent: report inventory + heartbeat to the platform"
    )
    parser.add_argument("--once", action="store_true", help="Run one report + heartbeat cycle then exit")
    parser.add_argument("--machine-id", default=None)
    parser.add_argument("--api-url", default=None)
    parser.add_argument("--api-token-env", default="AIOPS_API_TOKEN")
    parser.add_argument("--manifest", default=None)
    parser.add_argument("--policy", default=None)
    parser.add_argument("--host-catalog", default=None)
    parser.add_argument("--machine-registry", default=None)
    parser.add_argument("--report-interval", default=None)
    parser.add_argument("--heartbeat-interval", default=None)
    parser.add_argument("--request-timeout", default=None)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        config = load_config(args)
        once = args.once or _env_bool("AIOPS_AGENT_ONCE", False)
    except AgentConfigError as exc:
        _emit({"event": "agent_error", "ok": False, "error": {"code": "CONFIG_ERROR", "message": str(exc)}})
        return EXIT_USAGE
    if once:
        return run_once(config)

    stop_event = threading.Event()

    def request_stop(signum: int, _frame: Any) -> None:
        stop_event.set()

    for signal_name in ("SIGTERM", "SIGINT"):
        signum = getattr(signal, signal_name, None)
        if signum is not None:
            try:
                signal.signal(signum, request_stop)
            except (ValueError, OSError):
                pass
    return run_daemon(config, stop_event=stop_event)


if __name__ == "__main__":
    raise SystemExit(main())
