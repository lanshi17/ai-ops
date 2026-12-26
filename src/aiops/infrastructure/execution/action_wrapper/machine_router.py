"""Per-machine script routing and controlled SSH execution for Action Wrapper."""

from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable

from aiops.infrastructure.config import Settings
from aiops.infrastructure.host_catalog import load_host_catalog
from aiops.infrastructure.machine_config import MachineDefinition, MachineRegistry, load_machine_registry
from aiops.infrastructure.execution.runners.base import clean_output
from aiops.infrastructure.execution.action_wrapper.registry import ActionError, ActionRegistry, LocalScriptExecutor, ScriptExecutor, build_default_registry
from aiops.infrastructure.execution.action_wrapper.script_manifest import load_script_manifest

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class RemoteScriptExecutor:
    """Execute a manifest script on a remote machine over SSH.

    The command is assembled from a reviewed manifest path plus fixed argv by
    quoting each token with ``shlex.quote``. No user-controlled shell fragment
    is interpolated. Integrity is checked with remote ``sha256sum`` before the
    script runs when the manifest declares a digest.
    """

    def __init__(
        self,
        machine: MachineDefinition,
        settings: Settings,
        *,
        ssh_factory: Callable[..., Any] | None = None,
    ) -> None:
        self.machine = machine
        self.settings = settings
        self.ssh_factory = ssh_factory

    def _username(self) -> str | None:
        return self.machine.ssh_user or os.environ.get("AIOPS_SSH_USER") or None

    def _key_path(self) -> str | None:
        if self.machine.ssh_key_env:
            value = os.environ.get(self.machine.ssh_key_env)
            if not value:
                raise ActionError(
                    "EXECUTION_FAILED",
                    "SSH key environment variable is not set",
                    details={"ssh_key_env": self.machine.ssh_key_env},
                )
            return value
        return os.environ.get("AIOPS_SSH_KEY_PATH") or None

    def _connect(self, timeout: float) -> Any:
        username = self._username()
        key_path = self._key_path()
        port = int(self.machine.ssh_port or 22)
        factory = self.ssh_factory
        if factory is None:
            try:
                import paramiko  # type: ignore[import-not-found]
            except Exception as exc:  # pragma: no cover - optional dependency
                raise ActionError(
                    "EXECUTION_FAILED",
                    "SSH runner dependency is not installed",
                ) from exc

            def factory(host: str, *, username: str | None, key_path: str | None, port: int) -> Any:
                client = paramiko.SSHClient()
                known_hosts = (
                    getattr(self.settings, "ssh_known_hosts", None)
                    or os.environ.get("AIOPS_SSH_KNOWN_HOSTS")
                    or os.environ.get("AIOPS_SSH_KNOWN_HOSTS_PATH")
                )
                if known_hosts:
                    try:
                        client.load_host_keys(known_hosts)
                    except Exception as exc:
                        raise ActionError(
                            "EXECUTION_FAILED",
                            "SSH known_hosts could not be loaded",
                        ) from exc
                else:
                    client.load_system_host_keys()
                client.set_missing_host_key_policy(paramiko.RejectPolicy())
                kwargs: dict[str, Any] = {
                    "hostname": host,
                    "port": port,
                    "timeout": timeout,
                }
                if username:
                    kwargs["username"] = username
                if key_path:
                    kwargs["key_filename"] = key_path
                client.connect(**kwargs)
                return client
        try:
            return factory(
                self.machine.address,
                username=username,
                key_path=key_path,
                port=port,
            )
        except ActionError:
            raise
        except TimeoutError as exc:
            raise ActionError(
                "TIMEOUT",
                "SSH connection timed out",
                exit_code=5,
                details={"timeout_seconds": timeout},
            ) from exc
        except Exception as exc:
            if "timeout" in type(exc).__name__.lower():
                raise ActionError(
                    "TIMEOUT",
                    "SSH connection timed out",
                    exit_code=5,
                    details={"timeout_seconds": timeout},
                ) from exc
            raise ActionError("EXECUTION_FAILED", "SSH connection failed") from exc

    @staticmethod
    def _exec_command(client: Any, command: str, timeout: float) -> tuple[int, str, str]:
        try:
            stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
            out = stdout.read() if stdout is not None else b""
            err = stderr.read() if stderr is not None else b""
            channel = getattr(stdout, "channel", None)
            if channel is not None and hasattr(channel, "recv_exit_status"):
                code = channel.recv_exit_status()
            else:
                code = getattr(client, "last_exit_code", 0)
            if isinstance(out, bytes):
                out = out.decode("utf-8", errors="replace")
            if isinstance(err, bytes):
                err = err.decode("utf-8", errors="replace")
            return int(code), str(out), str(err)
        except ActionError:
            raise
        except TimeoutError as exc:
            raise ActionError(
                "TIMEOUT",
                "Script action timed out",
                exit_code=5,
                details={"timeout_seconds": timeout},
            ) from exc
        except Exception as exc:
            if "timeout" in type(exc).__name__.lower():
                raise ActionError(
                    "TIMEOUT",
                    "Script action timed out",
                    exit_code=5,
                    details={"timeout_seconds": timeout},
                ) from exc
            raise ActionError("EXECUTION_FAILED", "SSH command failed") from exc

    def _remote_sha256(self, client: Any, path_text: str, timeout: float) -> str:
        command = f"sha256sum -- {shlex.quote(path_text)}"
        code, out, _ = self._exec_command(client, command, timeout)
        if code != 0:
            raise ActionError(
                "EXECUTION_FAILED",
                "Registered script could not be read",
                details={"script": Path(path_text).name},
            )
        parts = out.strip().split()
        digest = parts[0].lower() if parts else ""
        if not SHA256_RE.fullmatch(digest):
            raise ActionError(
                "EXECUTION_FAILED",
                "Remote sha256sum output was invalid",
                details={"script": Path(path_text).name},
            )
        return digest

    def _check_exists(self, client: Any, path_text: str, timeout: float) -> None:
        command = f"test -f -- {shlex.quote(path_text)}"
        code, _, _ = self._exec_command(client, command, timeout)
        if code != 0:
            raise ActionError(
                "EXECUTION_FAILED",
                "Registered script is missing",
                details={"script": Path(path_text).name},
            )

    def run(
        self,
        script_path: Path,
        args: list[str],
        *,
        timeout: float,
        expected_sha256: str | None,
    ) -> dict[str, Any]:
        path_text = str(script_path)
        client = self._connect(timeout)
        try:
            if expected_sha256 is not None:
                actual = self._remote_sha256(client, path_text, timeout)
                if actual != expected_sha256:
                    raise ActionError(
                        "SCRIPT_INTEGRITY_ERROR",
                        "Registered script does not match the manifest sha256",
                        exit_code=6,
                        details={"script": script_path.name},
                    )
            else:
                self._check_exists(client, path_text, timeout)
            parent = str(script_path.parent.parent)
            argv = [path_text, *args]
            command = (
                f"cd -- {shlex.quote(parent)} && bash "
                + " ".join(shlex.quote(token) for token in argv)
            )
            code, out, err = self._exec_command(client, command, timeout)
            result = {
                "exit_code": code,
                "stdout_summary": clean_output(out, 2048),
                "stderr_summary": clean_output(err, 2048),
                "script": script_path.name,
            }
            if code != 0:
                raise ActionError(
                    "SCRIPT_FAILED",
                    "Script exited with a non-zero status",
                    details=result,
                )
            return result
        finally:
            close = getattr(client, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:
                    pass


@dataclass(frozen=True)
class MachineRouting:
    machine: MachineDefinition
    registry: ActionRegistry
    actions: frozenset[str]


class MachineActionRouter:
    """Route Action Wrapper calls to per-machine script manifests."""

    def __init__(
        self,
        config: MachineRegistry,
        settings: Settings,
        *,
        ssh_factory: Callable[..., Any] | None = None,
    ) -> None:
        self.config = config
        self.settings = settings
        self.routings: dict[str, MachineRouting] = {}
        for machine in config.machines:
            if not machine.enabled:
                continue
            manifest_path = machine.manifest_path
            catalog_path = machine.catalog_path
            if manifest_path is None and catalog_path is None and machine.transport == "local":
                if settings.host_catalog:
                    catalog_path = Path(settings.host_catalog).expanduser().resolve()
                elif settings.script_manifest:
                    manifest_path = Path(settings.script_manifest).expanduser().resolve()
            if manifest_path is None and catalog_path is None:
                continue
            if catalog_path is not None:
                catalog = load_host_catalog(catalog_path=catalog_path)
                entries = catalog.actions
                machine_settings = replace(
                    settings,
                    host_catalog=str(catalog_path),
                    script_manifest=None,
                )
            else:
                entries = load_script_manifest(manifest_path)
                machine_settings = replace(
                    settings,
                    host_catalog=None,
                    script_manifest=str(manifest_path),
                )
            executor: ScriptExecutor
            if machine.transport == "local":
                executor = LocalScriptExecutor()
            else:
                executor = RemoteScriptExecutor(machine, settings, ssh_factory=ssh_factory)
            machine_registry = build_default_registry(
                machine_settings,
                script_executor=executor,
            )
            self.routings[machine.machine_id] = MachineRouting(
                machine=machine,
                registry=machine_registry,
                actions=frozenset(entries),
            )

    def resolve(self, target: str) -> MachineDefinition | None:
        return self.config.resolve(target)

    def routing_for(self, machine: MachineDefinition) -> MachineRouting | None:
        return self.routings.get(machine.machine_id)

    def describe(self) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for machine in self.config.machines:
            routing = self.routings.get(machine.machine_id)
            items.append(
                {
                    "machine_id": machine.machine_id,
                    "name": machine.name,
                    "address": machine.address,
                    "transport": machine.transport,
                    "environment": machine.environment,
                    "tags": list(machine.tags),
                    "aliases": list(machine.aliases),
                    "enabled": machine.enabled,
                    "manifest": str(machine.manifest_path) if machine.manifest_path else None,
                    "catalog": str(machine.catalog_path) if machine.catalog_path else None,
                    "actions": sorted(routing.actions) if routing else [],
                }
            )
        return items

    def describe_machine_actions(self) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for machine in self.config.machines:
            routing = self.routings.get(machine.machine_id)
            if routing is None:
                continue
            for name in sorted(routing.actions):
                definition = routing.registry.get(name)
                if definition is None:
                    continue
                metadata = definition.metadata()
                metadata["machine_id"] = machine.machine_id
                items.append(metadata)
        return items


def build_machine_router(
    settings: Settings,
    *,
    ssh_factory: Callable[..., Any] | None = None,
) -> MachineActionRouter | None:
    if not settings.machine_registry:
        return None
    config = load_machine_registry(settings.machine_registry)
    return MachineActionRouter(config, settings, ssh_factory=ssh_factory)
