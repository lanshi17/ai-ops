"""Shared runner primitives and errors."""

from __future__ import annotations

import queue
import re
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, TypeVar

from aiops.infrastructure.security import redact_text

T = TypeVar("T")

HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,254}$")
SERVICE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@:-]{0,127}$")
CONTAINER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
K8S_NAME_RE = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")


class RunnerError(Exception):
    def __init__(
        self,
        code: str,
        message: str,
        *,
        exit_code: int | None = None,
        details: Any = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.exit_code = exit_code
        self.details = details


@dataclass
class RunnerResult:
    success: bool
    result: dict[str, Any] = field(default_factory=dict)
    error: dict[str, Any] | None = None
    exit_code: int | None = None


def ensure_allowed(value: str, allowed: set[str] | frozenset[str], kind: str) -> None:
    if value not in allowed:
        raise RunnerError(
            "RUNNER_FORBIDDEN_TARGET",
            f"{kind} is not in the allowlist",
            details={"kind": kind},
        )


def validate_host(value: str) -> str:
    if not HOST_RE.fullmatch(value or ""):
        raise RunnerError("RUNNER_INVALID_TARGET", "Invalid host target")
    return value


def validate_service(value: str) -> str:
    if not SERVICE_RE.fullmatch(value or ""):
        raise RunnerError("RUNNER_INVALID_TARGET", "Invalid service name")
    return value


def validate_container(value: str) -> str:
    if not CONTAINER_RE.fullmatch(value or ""):
        raise RunnerError("RUNNER_INVALID_TARGET", "Invalid container name")
    return value


def validate_k8s_name(value: str, kind: str) -> str:
    if not K8S_NAME_RE.fullmatch(value or "") or len(value) > 253:
        raise RunnerError("RUNNER_INVALID_TARGET", f"Invalid Kubernetes {kind}")
    return value


def clean_output(value: Any, limit: int = 2048) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    return redact_text(str(value), max_length=limit)


def run_with_timeout(fn: Callable[[], T], timeout: float, operation: str) -> T:
    """Run a blocking SDK call with a hard caller-side wait limit.

    Python cannot forcefully kill a thread, but the caller stops waiting and
    reports a stable timeout instead of blocking the action worker. Production
    SDK calls also receive their own timeout where the client supports it.
    """

    if timeout <= 0:
        raise RunnerError("RUNNER_TIMEOUT", f"{operation} timed out")
    result_queue: queue.Queue[tuple[bool, Any]] = queue.Queue(maxsize=1)

    def target() -> None:
        try:
            result_queue.put((True, fn()))
        except BaseException as exc:  # noqa: BLE001 - forwarded to caller
            result_queue.put((False, exc))

    worker = threading.Thread(target=target, name=f"runner-{operation}", daemon=True)
    worker.start()
    try:
        ok, value = result_queue.get(timeout=timeout)
    except queue.Empty as exc:
        raise RunnerError("RUNNER_TIMEOUT", f"{operation} timed out") from exc
    if not ok:
        raise value
    return value

