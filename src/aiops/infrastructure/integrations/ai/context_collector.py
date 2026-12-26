"""Read-only diagnostic context collector with fixed argv templates."""

from __future__ import annotations

import subprocess
from typing import Any, Callable

from aiops.infrastructure.execution.runners.base import RunnerError, validate_container, validate_k8s_name, validate_service
from aiops.infrastructure.security import isoformat_z, redact_text, utcnow


class DiagnosticContextCollector:
    """Run bounded read-only diagnostic commands on the local host.

    Commands are fixed argv built from validated parameters; no shell string is
    assembled and no user/AI supplied command is ever accepted. Output is
    redacted and byte-bounded before entering AI context.
    """

    def __init__(
        self,
        *,
        timeout_seconds: float = 8.0,
        max_output_bytes: int = 4096,
        max_items: int = 8,
        command_runner: Callable[[list[str], float], Any] | None = None,
    ) -> None:
        self.timeout_seconds = float(timeout_seconds)
        self.max_output_bytes = int(max_output_bytes)
        self.max_items = int(max_items)
        self.command_runner = command_runner

    def _run(self, argv: list[str]) -> Any:
        if self.command_runner is not None:
            return self.command_runner(argv, self.timeout_seconds)
        return subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=self.timeout_seconds,
            shell=False,
            check=False,
        )

    def _safe_service(self, value: Any) -> str | None:
        if not isinstance(value, str):
            return None
        try:
            return validate_service(value.strip())
        except RunnerError:
            return None

    def _safe_container(self, value: Any) -> str | None:
        if not isinstance(value, str):
            return None
        try:
            return validate_container(value.strip())
        except RunnerError:
            return None

    def _safe_namespace(self, value: Any) -> str | None:
        if not isinstance(value, str):
            return None
        try:
            return validate_k8s_name(value.strip(), "namespace")
        except RunnerError:
            return None

    @staticmethod
    def _incident_alert(incident: dict[str, Any]) -> dict[str, Any]:
        alert = incident.get("alert")
        return alert if isinstance(alert, dict) else {}

    def templates(self, incident: dict[str, Any]) -> list[tuple[str, list[str], str]]:
        alert = self._incident_alert(incident)
        labels = alert.get("labels") if isinstance(alert.get("labels"), dict) else {}
        target_value = (
            incident.get("target")
            if isinstance(incident.get("target"), str)
            else ""
        )
        target_lower = target_value.lower()
        target_type = (
            str(incident.get("target_type") or labels.get("target_type") or "").lower()
            or ("docker" if "docker" in target_lower else "linux")
        )
        service = self._safe_service(
            labels.get("service") or incident.get("service")
        )
        container = self._safe_container(
            labels.get("container") or alert.get("container")
        )
        namespace = self._safe_namespace(
            labels.get("namespace") or alert.get("namespace") or service
        )
        items: list[tuple[str, list[str], str]] = []
        if target_type == "docker":
            items.append(
                (
                    "docker_ps",
                    [
                        "docker",
                        "ps",
                        "--format",
                        "{{.Names}}\t{{.Status}}\t{{.Image}}",
                    ],
                    "docker",
                )
            )
            if container:
                items.append(
                    (
                        "docker_logs",
                        ["docker", "logs", "--tail", "50", container],
                        "docker",
                    )
                )
            return items
        if target_type == "kubernetes":
            if namespace:
                items.extend(
                    [
                        (
                            "k8s_pods",
                            ["kubectl", "get", "pods", "-n", namespace, "-o", "wide"],
                            "kubernetes",
                        ),
                        (
                            "k8s_events",
                            [
                                "kubectl",
                                "get",
                                "events",
                                "-n",
                                namespace,
                                "--sort-by=.lastTimestamp",
                            ],
                            "kubernetes",
                        ),
                    ]
                )
            return items
        # Linux defaults: bounded system state plus service status/log tail.
        items.extend(
            [
                ("linux_uname", ["uname", "-a"], "linux"),
                ("linux_uptime", ["uptime"], "linux"),
                ("linux_disk", ["df", "-h"], "linux"),
                ("linux_memory", ["free", "-m"], "linux"),
            ]
        )
        if service:
            items.append(
                (
                    "linux_service_status",
                    ["systemctl", "status", service, "--no-pager", "-n", "20"],
                    "linux",
                )
            )
            items.append(
                (
                    "linux_service_logs",
                    ["journalctl", "-u", service, "-n", "50", "--no-pager"],
                    "linux",
                )
            )
        return items

    def collect(self, incident: dict[str, Any]) -> dict[str, Any]:
        alert = self._incident_alert(incident)
        labels = alert.get("labels") if isinstance(alert.get("labels"), dict) else {}
        target_value = (
            incident.get("target")
            if isinstance(incident.get("target"), str)
            else ""
        )
        target_lower = target_value.lower()
        target_type = (
            str(incident.get("target_type") or labels.get("target_type") or "").lower()
            or ("docker" if "docker" in target_lower else "linux")
        )
        templates = self.templates(incident)[: self.max_items]
        results: list[dict[str, Any]] = []
        for name, argv, kind in templates:
            entry: dict[str, Any] = {
                "name": name,
                "kind": kind,
                "argv": argv,
                "ok": False,
                "exit_code": None,
                "output": "",
            }
            try:
                completed = self._run(argv)
            except subprocess.TimeoutExpired:
                entry["error"] = "timeout"
                results.append(entry)
                continue
            except FileNotFoundError:
                entry["error"] = "unavailable"
                results.append(entry)
                continue
            except Exception as exc:  # noqa: BLE001 - collector must never raise
                entry["error"] = type(exc).__name__
                results.append(entry)
                continue
            exit_code = getattr(completed, "returncode", None)
            stdout = getattr(completed, "stdout", "") or ""
            stderr = getattr(completed, "stderr", "") or ""
            raw = str(stdout)
            if stderr:
                raw = raw + ("\n" if raw else "") + str(stderr)
            output = redact_text(raw, max_length=max(1, self.max_output_bytes // 4))
            encoded = output.encode("utf-8")
            if len(encoded) > self.max_output_bytes:
                output = encoded[: self.max_output_bytes].decode("utf-8", errors="ignore")
            entry["ok"] = exit_code in (0, None) and not entry.get("error")
            entry["exit_code"] = exit_code
            entry["output"] = output
            results.append(entry)
        return {
            "target_type": target_type,
            "collected_at": isoformat_z(utcnow()),
            "read_only": True,
            "items": results,
            "truncated": len(self.templates(incident)) > self.max_items,
        }
