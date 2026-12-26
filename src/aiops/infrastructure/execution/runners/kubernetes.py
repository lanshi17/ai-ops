"""Kubernetes runner using optional Python client with injected test clients."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable, Iterable

from aiops.infrastructure.execution.runners.base import RunnerError, clean_output, ensure_allowed, run_with_timeout, validate_k8s_name


def _attr(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


class KubernetesRunner:
    def __init__(
        self,
        allowed_namespaces: Iterable[str] = (),
        *,
        apps_api: Any | None = None,
        core_api: Any | None = None,
        client_factory: Callable[[], tuple[Any, Any]] | None = None,
        default_timeout: float = 30,
    ) -> None:
        self.allowed_namespaces = frozenset(allowed_namespaces)
        self.apps_api = apps_api
        self.core_api = core_api
        self.client_factory = client_factory
        self.default_timeout = default_timeout

    def _ensure_clients(self) -> None:
        if self.apps_api is not None and self.core_api is not None:
            return
        if self.client_factory is not None:
            try:
                apps_api, core_api = self.client_factory()
            except Exception as exc:
                raise RunnerError("RUNNER_UNAVAILABLE", "Kubernetes client factory failed") from exc
            self.apps_api = self.apps_api or apps_api
            self.core_api = self.core_api or core_api
            return
        try:  # pragma: no cover - optional dependency
            from kubernetes import client as k8s_client
            from kubernetes import config as k8s_config
        except Exception as exc:
            raise RunnerError("RUNNER_UNAVAILABLE", "Kubernetes Python client is not installed") from exc
        try:  # pragma: no cover - environment-dependent
            try:
                k8s_config.load_incluster_config()
            except Exception:
                k8s_config.load_kube_config()
            self.apps_api = self.apps_api or k8s_client.AppsV1Api()
            self.core_api = self.core_api or k8s_client.CoreV1Api()
        except Exception as exc:
            raise RunnerError("RUNNER_UNAVAILABLE", "Kubernetes configuration unavailable") from exc

    def _validate_namespace(self, namespace: str) -> str:
        validate_k8s_name(namespace, "namespace")
        ensure_allowed(namespace, self.allowed_namespaces, "kubernetes_namespace")
        return namespace

    def _call(self, fn: Callable[[], Any], operation: str, timeout: float) -> Any:
        try:
            return run_with_timeout(fn, timeout, operation)
        except RunnerError:
            raise
        except Exception as exc:
            status = getattr(exc, "status", None)
            name = type(exc).__name__.lower()
            if status == 404 or "notfound" in name:
                raise RunnerError("RUNNER_NOT_FOUND", "Kubernetes resource not found") from exc
            if status == 403 or "forbidden" in name:
                raise RunnerError("RUNNER_FORBIDDEN", "Kubernetes permission denied") from exc
            if status in {408, 504} or "timeout" in name:
                raise RunnerError("RUNNER_TIMEOUT", "Kubernetes request timed out") from exc
            raise RunnerError("RUNNER_COMMAND_FAILED", "Kubernetes operation failed") from exc

    def restart_deployment(
        self,
        namespace: str,
        deployment: str,
        *,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        namespace = self._validate_namespace(namespace)
        deployment = validate_k8s_name(deployment, "deployment")
        effective_timeout = self.default_timeout if timeout is None else timeout
        self._ensure_clients()
        api = self.apps_api
        if api is None:
            raise RunnerError("RUNNER_UNAVAILABLE", "Kubernetes Apps API unavailable")
        restarted_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        patch = {
            "spec": {
                "template": {
                    "metadata": {
                        "annotations": {
                            "kubectl.kubernetes.io/restartedAt": restarted_at,
                        }
                    }
                }
            }
        }
        updated = self._call(
            lambda: api.patch_namespaced_deployment(
                name=deployment, namespace=namespace, body=patch
            ),
            "k8s-restart-deployment",
            effective_timeout,
        )
        return {
            "namespace": namespace,
            "deployment": deployment,
            "operation": "restart",
            "restarted_at": restarted_at,
            "name": _attr(updated, "metadata", {}) and _attr(_attr(updated, "metadata", {}), "name", deployment),
        }

    def deployment_status(
        self,
        namespace: str,
        deployment: str,
        *,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        namespace = self._validate_namespace(namespace)
        deployment = validate_k8s_name(deployment, "deployment")
        effective_timeout = self.default_timeout if timeout is None else timeout
        self._ensure_clients()
        api = self.apps_api
        if api is None:
            raise RunnerError("RUNNER_UNAVAILABLE", "Kubernetes Apps API unavailable")
        current = self._call(
            lambda: api.read_namespaced_deployment(name=deployment, namespace=namespace),
            "k8s-deployment-status",
            effective_timeout,
        )
        spec = _attr(current, "spec", {}) or {}
        status = _attr(current, "status", {}) or {}
        desired = int(_attr(spec, "replicas", 1) or 0)
        ready = int(_attr(status, "ready_replicas", 0) or 0)
        available = int(_attr(status, "available_replicas", 0) or 0)
        updated = int(_attr(status, "updated_replicas", 0) or 0)
        healthy = desired > 0 and ready >= desired and available >= desired
        return {
            "namespace": namespace,
            "deployment": deployment,
            "operation": "status",
            "desired": desired,
            "ready": ready,
            "available": available,
            "updated": updated,
            "healthy": healthy,
        }

    def pod_logs(
        self,
        namespace: str,
        pod: str,
        *,
        tail: int = 100,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        namespace = self._validate_namespace(namespace)
        pod = validate_k8s_name(pod, "pod")
        tail = max(1, min(int(tail), 1000))
        effective_timeout = self.default_timeout if timeout is None else timeout
        self._ensure_clients()
        api = self.core_api
        if api is None:
            raise RunnerError("RUNNER_UNAVAILABLE", "Kubernetes Core API unavailable")
        raw = self._call(
            lambda: api.read_namespaced_pod_log(
                name=pod, namespace=namespace, tail_lines=tail
            ),
            "k8s-pod-logs",
            effective_timeout,
        )
        return {
            "namespace": namespace,
            "pod": pod,
            "operation": "logs",
            "tail": tail,
            "logs": clean_output(raw, 4096),
        }

