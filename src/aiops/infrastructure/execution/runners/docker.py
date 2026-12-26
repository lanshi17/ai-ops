"""Docker runner with allowlisted containers and optional Docker SDK."""

from __future__ import annotations

from fnmatch import fnmatchcase
from typing import Any, Callable, Iterable

from aiops.infrastructure.execution.runners.base import RunnerError, clean_output, ensure_allowed, run_with_timeout, validate_container


class DockerRunner:
    def __init__(
        self,
        allowed_containers: Iterable[str] = (),
        *,
        client: Any | None = None,
        client_factory: Callable[[], Any] | None = None,
        default_timeout: float = 30,
    ) -> None:
        self.allowed_containers = tuple(allowed_containers)
        self._client = client
        self.client_factory = client_factory
        self.default_timeout = default_timeout

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client
        if self.client_factory is not None:
            try:
                self._client = self.client_factory()
            except Exception as exc:
                raise RunnerError("RUNNER_UNAVAILABLE", "Docker client unavailable") from exc
            return self._client
        try:
            import docker  # type: ignore[import-not-found]
        except Exception as exc:  # pragma: no cover - optional dependency
            raise RunnerError("RUNNER_UNAVAILABLE", "Docker SDK is not installed") from exc
        try:
            self._client = docker.from_env(timeout=self.default_timeout)
        except Exception as exc:
            raise RunnerError("RUNNER_UNAVAILABLE", "Docker SDK could not connect") from exc
        return self._client

    def _check_container(self, container: str) -> str:
        validate_container(container)
        if not self.allowed_containers:
            raise RunnerError(
                "RUNNER_FORBIDDEN_TARGET",
                "No Docker containers are allowlisted",
            )
        if not any(fnmatchcase(container, pattern) for pattern in self.allowed_containers):
            raise RunnerError(
                "RUNNER_FORBIDDEN_TARGET", "Docker container is not allowlisted"
            )
        return container

    @staticmethod
    def _classify_exception(exc: BaseException) -> RunnerError:
        if isinstance(exc, RunnerError):
            return exc
        name = type(exc).__name__.lower()
        status = getattr(exc, "status_code", None)
        if "notfound" in name or status == 404:
            return RunnerError("RUNNER_NOT_FOUND", "Docker container not found")
        if "timeout" in name or status in {408, 504}:
            return RunnerError("RUNNER_TIMEOUT", "Docker operation timed out")
        if "permission" in name or status == 403:
            return RunnerError("RUNNER_FORBIDDEN", "Docker permission denied")
        if "connection" in name or "docker" in name:
            return RunnerError("RUNNER_UNAVAILABLE", "Docker daemon unavailable")
        return RunnerError("RUNNER_COMMAND_FAILED", "Docker operation failed")

    def _call(self, fn: Callable[[], Any], operation: str, timeout: float) -> Any:
        try:
            return run_with_timeout(fn, timeout, operation)
        except RunnerError:
            raise
        except Exception as exc:
            raise self._classify_exception(exc) from exc

    def _get_container(self, container: str, timeout: float) -> Any:
        client = self._get_client()
        try:
            return self._call(
                lambda: client.containers.get(container), "docker-get", timeout
            )
        except RunnerError as exc:
            if exc.code == "RUNNER_COMMAND_FAILED":
                raise RunnerError("RUNNER_NOT_FOUND", "Docker container not found") from exc
            raise

    def restart_container(self, container: str, timeout: float | None = None) -> dict[str, Any]:
        name = self._check_container(container)
        effective_timeout = self.default_timeout if timeout is None else timeout
        if effective_timeout <= 0:
            raise RunnerError("RUNNER_TIMEOUT", "Docker restart timed out")
        target = self._get_container(name, effective_timeout)
        try:
            result = self._call(
                lambda: target.restart(timeout=max(1, int(effective_timeout))),
                "docker-restart",
                effective_timeout,
            )
            status = getattr(target, "status", None)
            if status is None:
                target = self._get_container(name, effective_timeout)
                status = getattr(target, "status", None)
            attrs = getattr(target, "attrs", {}) or {}
            state = (attrs.get("State") or {}).get("Status") if isinstance(attrs, dict) else None
            return {
                "container": name,
                "operation": "restart",
                "status": status or state or "restarted",
                "container_id": getattr(target, "id", None),
                "result": clean_output(result, 256),
            }
        except RunnerError:
            raise
        except Exception as exc:
            raise self._classify_exception(exc) from exc

    def container_status(self, container: str, timeout: float | None = None) -> dict[str, Any]:
        name = self._check_container(container)
        effective_timeout = self.default_timeout if timeout is None else timeout
        target = self._get_container(name, effective_timeout)
        status = getattr(target, "status", None)
        attrs = getattr(target, "attrs", {}) or {}
        if status is None and isinstance(attrs, dict):
            state = attrs.get("State") or {}
            if isinstance(state, dict):
                status = state.get("Status")
        return {
            "container": name,
            "operation": "status",
            "status": status or "unknown",
            "running": status == "running",
            "container_id": getattr(target, "id", None),
        }

    def container_logs(
        self, container: str, *, tail: int = 100, timeout: float | None = None
    ) -> dict[str, Any]:
        name = self._check_container(container)
        tail = max(1, min(int(tail), 1000))
        effective_timeout = self.default_timeout if timeout is None else timeout
        target = self._get_container(name, effective_timeout)
        try:
            raw = self._call(
                lambda: target.logs(tail=tail, timestamps=False),
                "docker-logs",
                effective_timeout,
            )
        except RunnerError:
            raise
        except Exception as exc:
            raise self._classify_exception(exc) from exc
        return {
            "container": name,
            "operation": "logs",
            "tail": tail,
            "logs": clean_output(raw, 4096),
        }

