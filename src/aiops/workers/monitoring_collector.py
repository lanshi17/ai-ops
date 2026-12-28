"""Read-only monitoring collector: SSH/local resource and network attack reports."""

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
from datetime import datetime
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import quote

import httpx

from aiops.infrastructure.machine_config import MachineConfigError, MachineDefinition, load_machine_registry
from aiops.infrastructure.monitoring import (
    ScriptRunner,
    collect_network_attacks,
    collect_resources,
)
from aiops.infrastructure.security import redact_text, utcnow

EXIT_OK = 0
EXIT_RUNTIME = 1
EXIT_USAGE = 2


class MonitorConfigError(ValueError):
    """Raised when monitor configuration is invalid."""


@dataclass(frozen=True)
class MonitorConfig:
    registry_path: str
    api_url: str
    token_env: str
    interval: float = 60.0
    attack_interval: float = 300.0
    timeout: float = 15.0
    window_days: int = 7
    machine_ids: tuple[str, ...] = ()
    include_resources: bool = True
    include_attacks: bool = True


def _positive_float(raw: str | float, name: str) -> float:
    try:
        value = float(raw)
    except (TypeError, ValueError) as exc:
        raise MonitorConfigError(f"{name} must be a positive number") from exc
    if not math.isfinite(value) or value <= 0:
        raise MonitorConfigError(f"{name} must be a positive number")
    return value


def load_config(args: argparse.Namespace, environ: Mapping[str, str] | None = None) -> MonitorConfig:
    env = os.environ if environ is None else environ
    registry = (
        args.machine_registry
        or env.get("AIOPS_MACHINE_REGISTRY")
        or ""
    ).strip()
    if not registry:
        raise MonitorConfigError(
            "AIOPS_MACHINE_REGISTRY or --machine-registry is required"
        )
    api_url = (
        args.api_url
        or env.get("AIOPS_INCIDENT_API_URL")
        or ""
    ).strip().rstrip("/")
    if not api_url:
        raise MonitorConfigError("AIOPS_INCIDENT_API_URL or --api-url is required")
    token_env = (args.api_token_env or "AIOPS_API_TOKEN").strip()
    if not token_env or not env.get(token_env):
        raise MonitorConfigError(f"environment variable {token_env} is required")
    interval = _positive_float(
        args.interval
        if args.interval is not None
        else env.get("AIOPS_MONITOR_INTERVAL_SECONDS", "60"),
        "AIOPS_MONITOR_INTERVAL_SECONDS",
    )
    attack_interval = _positive_float(
        args.attack_interval
        if args.attack_interval is not None
        else env.get("AIOPS_MONITOR_ATTACK_INTERVAL_SECONDS", "300"),
        "AIOPS_MONITOR_ATTACK_INTERVAL_SECONDS",
    )
    timeout = _positive_float(
        args.timeout
        if args.timeout is not None
        else env.get("AIOPS_MONITOR_SSH_TIMEOUT_SECONDS", "15"),
        "AIOPS_MONITOR_SSH_TIMEOUT_SECONDS",
    )
    if args.window_days is not None:
        window_days = int(args.window_days)
    else:
        raw_window = env.get("AIOPS_MONITOR_ATTACK_WINDOW_DAYS", "7")
        try:
            window_days = int(raw_window)
        except ValueError as exc:
            raise MonitorConfigError(
                "AIOPS_MONITOR_ATTACK_WINDOW_DAYS must be an integer"
            ) from exc
    if not 1 <= window_days <= 14:
        raise MonitorConfigError("window_days must be between 1 and 14")
    raw_ids = args.machine_id or []
    if isinstance(raw_ids, str):
        raw_ids = [raw_ids]
    machine_ids: list[str] = []
    for item in raw_ids:
        for part in str(item).split(","):
            cleaned = part.strip()
            if cleaned and cleaned not in machine_ids:
                machine_ids.append(cleaned)
    include_resources = not bool(args.attacks_only)
    include_attacks = not bool(args.resources_only)
    if not include_resources and not include_attacks:
        raise MonitorConfigError("nothing to collect")
    return MonitorConfig(
        registry_path=registry,
        api_url=api_url,
        token_env=token_env,
        interval=interval,
        attack_interval=attack_interval,
        timeout=timeout,
        window_days=window_days,
        machine_ids=tuple(machine_ids),
        include_resources=include_resources,
        include_attacks=include_attacks,
    )


def _emit(payload: dict[str, Any], token: str = "") -> None:
    text = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    if token:
        text = text.replace(token, "[REDACTED]")
    sys.stdout.write(text + "\n")
    sys.stdout.flush()


def _safe_error(exc: Exception, token: str) -> str:
    message = redact_text(str(exc), max_length=300)
    if token:
        message = message.replace(token, "[REDACTED]")
    return message


def select_machines(
    registry_path: str, machine_ids: Sequence[str] = ()
) -> list[MachineDefinition]:
    registry = load_machine_registry(registry_path)
    if not machine_ids:
        return [machine for machine in registry.machines if machine.enabled]
    selected: list[MachineDefinition] = []
    seen: set[str] = set()
    for identifier in machine_ids:
        machine = registry.resolve(identifier)
        if machine is None:
            raise MonitorConfigError(
                f"machine not found in registry: {identifier}"
            )
        if not machine.enabled:
            raise MonitorConfigError(f"machine is disabled: {machine.machine_id}")
        if machine.machine_id not in seen:
            selected.append(machine)
            seen.add(machine.machine_id)
    return selected


def upload_report(
    *,
    api_url: str,
    path: str,
    payload: dict[str, Any],
    token: str,
    timeout: float,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, Any]:
    if not token:
        raise MonitorConfigError("API token is empty")
    url = api_url.rstrip("/") + path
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
            response = client.post(url, json=payload, headers=headers)
    except httpx.HTTPError as exc:
        raise MonitorConfigError(
            f"upload request failed: {type(exc).__name__}"
        ) from exc
    try:
        body = response.json()
    except ValueError:
        body = None
    if response.status_code >= 400:
        code = "HTTP_ERROR"
        message = f"HTTP {response.status_code}"
        if isinstance(body, dict):
            code = str(body.get("code") or code)
            message = str(body.get("message") or message)
        raise MonitorConfigError(f"{code}: {redact_text(message, max_length=300)}")
    if not isinstance(body, dict):
        raise MonitorConfigError("upload response must be a JSON object")
    return body


def run_cycle(
    config: MonitorConfig,
    *,
    include_resources: bool,
    include_attacks: bool,
    runner: ScriptRunner | None = None,
    transport: httpx.BaseTransport | None = None,
    environ: Mapping[str, str] | None = None,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    env = os.environ if environ is None else environ
    token = env.get(config.token_env) or ""
    machines = select_machines(config.registry_path, config.machine_ids)
    results: list[dict[str, Any]] = []
    current = now or utcnow()
    for machine in machines:
        if include_resources:
            entry: dict[str, Any] = {"event": "resources", "machine_id": machine.machine_id}
            try:
                report = collect_resources(
                    machine,
                    timeout=config.timeout,
                    environ=env,
                    runner=runner,
                    now=current,
                )
                uploaded = upload_report(
                    api_url=config.api_url,
                    path=f"/api/v1/machines/{quote(machine.machine_id, safe='')}/resources",
                    payload=report,
                    token=token,
                    timeout=min(config.timeout, 15.0),
                    transport=transport,
                )
                entry.update(
                    {
                        "ok": True,
                        "cpu_usage_percent": report["cpu"]["usage_percent"],
                        "memory_usage_percent": report["memory"]["usage_percent"],
                        "disk_usage_percent": report["disk"]["usage_percent"],
                        "gpu_count": report["gpu"]["count"],
                        "gpu_avg_utilization_percent": uploaded.get("gpu", {}).get(
                            "avg_utilization_percent"
                        ),
                        "snapshot_id": uploaded.get("snapshot_id"),
                        "idempotent": uploaded.get("idempotent"),
                    }
                )
            except Exception as exc:
                entry.update({"ok": False, "error": _safe_error(exc, token)})
            results.append(entry)
        if include_attacks:
            entry = {"event": "network_attacks", "machine_id": machine.machine_id}
            try:
                report = collect_network_attacks(
                    machine,
                    timeout=max(config.timeout, 20.0),
                    window_days=config.window_days,
                    environ=env,
                    runner=runner,
                    now=current,
                )
                uploaded = upload_report(
                    api_url=config.api_url,
                    path=f"/api/v1/machines/{quote(machine.machine_id, safe='')}/network-attacks",
                    payload=report,
                    token=token,
                    timeout=min(max(config.timeout, 20.0), 30.0),
                    transport=transport,
                )
                today = report["daily"][-1] if report["daily"] else {}
                entry.update(
                    {
                        "ok": True,
                        "today": today.get("day"),
                        "today_attempts": today.get("attempts", 0),
                        "today_blocked": today.get("blocked", 0),
                        "today_unique_sources": today.get("unique_sources", 0),
                        "daily_created": uploaded.get("daily_created"),
                        "daily_updated": uploaded.get("daily_updated"),
                        "events_created": uploaded.get("events_created"),
                        "events_updated": uploaded.get("events_updated"),
                    }
                )
            except Exception as exc:
                entry.update({"ok": False, "error": _safe_error(exc, token)})
            results.append(entry)
    return results


def run_once(
    config: MonitorConfig,
    *,
    runner: ScriptRunner | None = None,
    transport: httpx.BaseTransport | None = None,
    environ: Mapping[str, str] | None = None,
    now: datetime | None = None,
) -> int:
    token = (os.environ if environ is None else environ).get(config.token_env) or ""
    try:
        results = run_cycle(
            config,
            include_resources=config.include_resources,
            include_attacks=config.include_attacks,
            runner=runner,
            transport=transport,
            environ=environ,
            now=now,
        )
    except (MachineConfigError, MonitorConfigError) as exc:
        _emit(
            {
                "event": "monitor_error",
                "ok": False,
                "error": {"code": "CONFIG_ERROR", "message": _safe_error(exc, token)},
            },
            token,
        )
        return EXIT_RUNTIME
    for entry in results:
        _emit(entry, token)
    return EXIT_OK if all(entry.get("ok") for entry in results) else EXIT_RUNTIME


def run_daemon(
    config: MonitorConfig,
    *,
    stop_event: Any | None = None,
    clock: Callable[[], float] = time.monotonic,
    runner: ScriptRunner | None = None,
    transport: httpx.BaseTransport | None = None,
    environ: Mapping[str, str] | None = None,
) -> int:
    token = (os.environ if environ is None else environ).get(config.token_env) or ""
    event = stop_event or threading.Event()
    next_resources = 0.0
    next_attacks = 0.0
    while not event.is_set():
        now = clock()
        include_resources = config.include_resources and now >= next_resources
        include_attacks = config.include_attacks and now >= next_attacks
        if include_resources or include_attacks:
            try:
                results = run_cycle(
                    config,
                    include_resources=include_resources,
                    include_attacks=include_attacks,
                    runner=runner,
                    transport=transport,
                    environ=environ,
                )
                for entry in results:
                    _emit(entry, token)
            except Exception as exc:
                _emit(
                    {
                        "event": "monitor_error",
                        "ok": False,
                        "error": {"code": "CYCLE_ERROR", "message": _safe_error(exc, token)},
                    },
                    token,
                )
            if include_resources:
                next_resources = clock() + config.interval
            if include_attacks:
                next_attacks = clock() + config.attack_interval
        upcoming = []
        if config.include_resources:
            upcoming.append(next_resources)
        if config.include_attacks:
            upcoming.append(next_attacks)
        wait = max(0.1, min(upcoming) - clock()) if upcoming else 60.0
        if event.wait(wait):
            break
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Read-only SSH/local monitoring collector for machine hardware resources "
            "and daily network attack/block statistics"
        )
    )
    parser.add_argument("--once", action="store_true", help="Collect one cycle and exit")
    parser.add_argument("--machine-id", action="append", default=[], help="Machine ID/alias to collect (repeatable, comma-separated)")
    parser.add_argument("--machine-registry", "--registry", dest="machine_registry", default=None)
    parser.add_argument("--api-url", default=None)
    parser.add_argument("--api-token-env", default="AIOPS_API_TOKEN")
    parser.add_argument("--interval", default=None)
    parser.add_argument("--attack-interval", default=None)
    parser.add_argument("--timeout", default=None)
    parser.add_argument("--window-days", type=int, default=None)
    parser.add_argument("--resources-only", action="store_true")
    parser.add_argument("--attacks-only", action="store_true")
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    runner: ScriptRunner | None = None,
    transport: httpx.BaseTransport | None = None,
    environ: Mapping[str, str] | None = None,
) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    env = os.environ if environ is None else environ
    token = env.get((args.api_token_env or "AIOPS_API_TOKEN").strip()) or ""
    try:
        config = load_config(args, env)
    except MonitorConfigError as exc:
        _emit(
            {
                "event": "monitor_error",
                "ok": False,
                "error": {"code": "CONFIG_ERROR", "message": _safe_error(exc, token)},
            },
            token,
        )
        return EXIT_USAGE
    if args.once or env.get("AIOPS_MONITOR_ONCE", "").lower() in {"1", "true", "yes"}:
        return run_once(
            config,
            runner=runner,
            transport=transport,
            environ=env,
        )
    stop_event = threading.Event()

    def request_stop(_signum: int, _frame: Any) -> None:
        stop_event.set()

    for signal_name in ("SIGTERM", "SIGINT"):
        signum = getattr(signal, signal_name, None)
        if signum is not None:
            try:
                signal.signal(signum, request_stop)
            except (ValueError, OSError):
                pass
    return run_daemon(
        config,
        stop_event=stop_event,
        runner=runner,
        transport=transport,
        environ=env,
    )


if __name__ == "__main__":
    raise SystemExit(main())
