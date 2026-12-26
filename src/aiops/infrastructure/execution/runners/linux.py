"""Linux runner: controlled local commands and SSH via optional paramiko."""

from __future__ import annotations

import os
import shlex
import socket
import subprocess
from typing import Any, Callable

from aiops.infrastructure.execution.runners.base import RunnerError, clean_output, ensure_allowed, validate_host, validate_service


class LinuxRunner:
    """Execute fixed Linux service operations, never command strings."""

    def __init__(
        self,
        allowed_hosts: tuple[str, ...] | list[str] = ("localhost", "local"),
        *,
        local_hosts: tuple[str, ...] | None = None,
        command_runner: Callable[[list[str], float], Any] | None = None,
        ssh_factory: Callable[..., Any] | None = None,
        ssh_user: str | None = None,
        ssh_key_path: str | None = None,
        known_hosts_path: str | None = None,
    ) -> None:
        self.allowed_hosts = frozenset(allowed_hosts)
        self.local_hosts = frozenset(
            local_hosts
            if local_hosts is not None
            else ("localhost", "local", "127.0.0.1", "::1", socket.gethostname())
        )
        self.command_runner = command_runner
        self.ssh_factory = ssh_factory
        self.ssh_user = ssh_user
        self.ssh_key_path = ssh_key_path
        self.known_hosts_path = (
            known_hosts_path
            or os.environ.get("AIOPS_SSH_KNOWN_HOSTS")
            or os.environ.get("AIOPS_SSH_KNOWN_HOSTS_PATH")
        )

    def _check_host(self, target: str) -> str:
        validate_host(target)
        ensure_allowed(target, self.allowed_hosts, "linux_host")
        return target

    def _run_local(self, argv: list[str], timeout: float) -> Any:
        if self.command_runner is not None:
            try:
                result = self.command_runner(argv, timeout)
            except subprocess.TimeoutExpired as exc:
                raise RunnerError("RUNNER_TIMEOUT", "Linux command timed out") from exc
            except FileNotFoundError as exc:
                raise RunnerError("RUNNER_UNAVAILABLE", "Linux command unavailable") from exc
            return result
        try:
            return subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
                shell=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise RunnerError("RUNNER_TIMEOUT", "Linux command timed out") from exc
        except FileNotFoundError as exc:
            raise RunnerError("RUNNER_UNAVAILABLE", "Linux command unavailable") from exc
        except OSError as exc:
            raise RunnerError("RUNNER_UNAVAILABLE", "Linux command could not be started") from exc

    def _ssh_exec(self, target: str, command: str, timeout: float) -> Any:
        factory = self.ssh_factory
        if factory is None:
            try:
                import paramiko  # type: ignore[import-not-found]
            except Exception as exc:  # pragma: no cover - optional dependency
                raise RunnerError("RUNNER_UNAVAILABLE", "SSH runner dependency is not installed") from exc

            def factory(host: str, *, username: str | None, key_path: str | None) -> Any:
                client = paramiko.SSHClient()
                if self.known_hosts_path:
                    try:
                        client.load_host_keys(self.known_hosts_path)
                    except Exception as exc:
                        raise RunnerError(
                            "RUNNER_UNAVAILABLE",
                            "SSH known_hosts could not be loaded",
                        ) from exc
                else:
                    client.load_system_host_keys()
                client.set_missing_host_key_policy(paramiko.RejectPolicy())
                kwargs: dict[str, Any] = {"hostname": host, "timeout": timeout}
                if username:
                    kwargs["username"] = username
                if key_path:
                    kwargs["key_filename"] = key_path
                client.connect(**kwargs)
                return client

        try:
            client = factory(target, username=self.ssh_user, key_path=self.ssh_key_path)
        except RunnerError:
            raise
        except Exception as exc:
            raise RunnerError("RUNNER_COMMAND_FAILED", "SSH connection failed") from exc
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
            return subprocess.CompletedProcess([command], code, out, err)
        except TimeoutError as exc:
            raise RunnerError("RUNNER_TIMEOUT", "SSH command timed out") from exc
        except Exception as exc:
            name = type(exc).__name__.lower()
            if "timeout" in name:
                raise RunnerError("RUNNER_TIMEOUT", "SSH command timed out") from exc
            raise RunnerError("RUNNER_COMMAND_FAILED", "SSH command failed") from exc
        finally:
            close = getattr(client, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:
                    pass

    def _execute(self, target: str, argv: list[str], remote_command: str, timeout: float) -> Any:
        host = self._check_host(target)
        if timeout <= 0:
            raise RunnerError("RUNNER_TIMEOUT", "Linux operation timed out")
        if host in self.local_hosts:
            return self._run_local(argv, timeout)
        return self._ssh_exec(host, remote_command, timeout)

    def restart_service(self, target: str, service: str, timeout: float = 30) -> dict[str, Any]:
        service = validate_service(service)
        command = f"sudo systemctl restart {shlex.quote(service)}"
        completed = self._execute(
            target, ["systemctl", "restart", service], command, timeout
        )
        exit_code = int(getattr(completed, "returncode", 1))
        out = clean_output(getattr(completed, "stdout", ""))
        err = clean_output(getattr(completed, "stderr", ""))
        if exit_code != 0:
            raise RunnerError(
                "RUNNER_COMMAND_FAILED",
                "Service restart failed",
                exit_code=exit_code,
                details={"exit_code": exit_code, "stderr": err},
            )
        return {
            "host": target,
            "service": service,
            "operation": "restart",
            "exit_code": exit_code,
            "stdout": out,
            "stderr": err,
        }

    def service_status(self, target: str, service: str, timeout: float = 15) -> dict[str, Any]:
        service = validate_service(service)
        command = f"systemctl is-active {shlex.quote(service)}"
        completed = self._execute(target, ["systemctl", "is-active", service], command, timeout)
        exit_code = int(getattr(completed, "returncode", 1))
        state = clean_output(getattr(completed, "stdout", ""), 128).strip() or "unknown"
        err = clean_output(getattr(completed, "stderr", ""), 512)
        return {
            "host": target,
            "service": service,
            "operation": "status",
            "healthy": exit_code == 0 and state == "active",
            "state": state,
            "stderr": err,
            "exit_code": exit_code,
        }
