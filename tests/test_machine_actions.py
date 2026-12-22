from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from aiops.action_wrapper import (
    EXIT_EXECUTION_FAILED,
    EXIT_FORBIDDEN_TARGET,
    EXIT_OK,
    EXIT_UNKNOWN_ACTION,
    ActionWrapper,
)
from aiops.action_wrapper.idempotency import ActionIdempotencyStore
from aiops.machine_config import MachineConfigError, load_machine_registry

from conftest import make_settings


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class FakeStream:
    def __init__(self, data: bytes, code: int):
        self._data = data
        self.channel = SimpleNamespace(recv_exit_status=lambda: code)

    def read(self) -> bytes:
        return self._data


class FakeSSHClient:
    def __init__(
        self,
        *,
        digest: str,
        missing: bool = False,
        exec_code: int = 0,
        exec_out: bytes = b"remote ok\n",
    ):
        self.digest = digest
        self.missing = missing
        self.exec_code = exec_code
        self.exec_out = exec_out
        self.commands: list[tuple[str, float]] = []
        self.closed = False

    def exec_command(self, command: str, timeout: float | None = None):
        self.commands.append((command, float(timeout or 0)))
        if command.startswith("sha256sum -- "):
            return (
                None,
                FakeStream(f"{self.digest}  /opt/aiops/echo.sh\n".encode(), 0),
                FakeStream(b"", 0),
            )
        if command.startswith("test -f -- "):
            code = 1 if self.missing else 0
            return None, FakeStream(b"", code), FakeStream(b"", 0)
        if command.startswith("cd -- "):
            return None, FakeStream(self.exec_out, self.exec_code), FakeStream(b"", 0)
        raise AssertionError(f"unexpected remote command: {command}")

    def close(self) -> None:
        self.closed = True


class FakeSSHFactory:
    def __init__(self, client: FakeSSHClient):
        self.client = client
        self.calls: list[dict] = []

    def __call__(self, host: str, *, username, key_path, port):
        self.calls.append(
            {"host": host, "username": username, "key_path": key_path, "port": port}
        )
        return self.client


def write_manifest(path: Path, entries: list[dict]) -> Path:
    path.write_text(
        json.dumps({"schema_version": 1, "scripts": entries}),
        encoding="utf-8",
    )
    return path


ECHO_SCHEMA = {
    "type": "object",
    "properties": {"message": {"type": "string", "minLength": 1, "maxLength": 100}},
    "required": ["message"],
    "additionalProperties": False,
}
EMPTY_SCHEMA = {
    "type": "object",
    "properties": {},
    "required": [],
    "additionalProperties": False,
}


def build_wrapper(tmp_path: Path, monkeypatch, *, digest_override: str | None = None, missing: bool = False):
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    local_script = repo / "local-echo.sh"
    local_content = b"#!/usr/bin/env bash\nprintf 'argc=%s\\n' \"$#\"\nprintf '%s\\n' \"$1\"\n"
    local_script.write_bytes(local_content)
    local_script.chmod(0o755)
    local_digest = _digest(local_content)

    remote_digest = digest_override or ("b" * 64)
    local_manifest = write_manifest(
        tmp_path / "local.manifest.yaml",
        [
            {
                "action": "test.echo",
                "script": str(local_script),
                "sha256": local_digest,
                "reference": "scripts/local-echo.sh",
                "source": "local-test",
                "category": "test",
                "description": "local echo",
                "risk_level": "low",
                "requires_human": False,
                "auto_execute": False,
                "read_only": True,
                "deduplicate": True,
                "timeout_seconds": 5,
                "free_text_fields": ["message"],
                "schema": ECHO_SCHEMA,
                "argv": [{"param": "message"}],
            },
            {
                "action": "local.only",
                "script": str(local_script),
                "sha256": local_digest,
                "reference": "scripts/local-echo.sh",
                "source": "local-test",
                "category": "test",
                "risk_level": "low",
                "requires_human": False,
                "auto_execute": False,
                "read_only": True,
                "deduplicate": False,
                "timeout_seconds": 5,
                "schema": EMPTY_SCHEMA,
                "argv": [],
            },
        ],
    )
    remote_manifest = write_manifest(
        tmp_path / "remote.manifest.yaml",
        [
            {
                "action": "test.echo",
                "script": "/opt/aiops/echo.sh",
                "sha256": "b" * 64,
                "reference": "scripts/remote-echo.sh",
                "source": "remote-test",
                "category": "test",
                "description": "remote echo",
                "risk_level": "low",
                "requires_human": False,
                "auto_execute": False,
                "read_only": True,
                "deduplicate": True,
                "timeout_seconds": 5,
                "free_text_fields": ["message"],
                "schema": ECHO_SCHEMA,
                "argv": [{"param": "message"}],
            },
            {
                "action": "remote.nohash",
                "script": "/opt/aiops/missing.sh",
                "reference": "scripts/remote-missing.sh",
                "source": "remote-test",
                "category": "test",
                "risk_level": "low",
                "requires_human": False,
                "auto_execute": False,
                "read_only": True,
                "deduplicate": False,
                "timeout_seconds": 5,
                "schema": EMPTY_SCHEMA,
                "argv": [],
            },
            {
                "action": "remote.only",
                "script": "/opt/aiops/echo.sh",
                "sha256": "b" * 64,
                "reference": "scripts/remote-echo.sh",
                "source": "remote-test",
                "category": "test",
                "risk_level": "low",
                "requires_human": False,
                "auto_execute": False,
                "read_only": True,
                "deduplicate": False,
                "timeout_seconds": 5,
                "schema": EMPTY_SCHEMA,
                "argv": [],
            },
        ],
    )
    registry_path = tmp_path / "machines.yaml"
    registry_path.write_text(
        f"""schema_version: 1
machines:
  - machine_id: local-a
    name: local-a
    address: localhost
    transport: local
    tags: [local, control]
    aliases: [local, localhost]
    enabled: true
    manifest: {local_manifest}
  - machine_id: host-a
    name: host-a
    address: host-a.example.invalid
    transport: ssh
    environment: production
    tags: [linux, service]
    aliases: [prod-a]
    enabled: true
    ssh_user: ops
    ssh_port: 2222
    ssh_key_env: AIOPS_SSH_KEY_HOST_A
    manifest: {remote_manifest}
  - machine_id: host-b
    name: host-b
    address: host-b.example.invalid
    transport: ssh
    environment: production
    enabled: false
    manifest: {remote_manifest}
""",
        encoding="utf-8",
    )
    client = FakeSSHClient(digest=remote_digest, missing=missing)
    factory = FakeSSHFactory(client)
    monkeypatch.setenv("AIOPS_SSH_KEY_HOST_A", "/run/testing/host-a-key")
    settings = make_settings(
        tmp_path,
        repository_root=str(repo),
        allowed_targets=("local", "localhost"),
        linux_allowed_hosts=("localhost", "local"),
        machine_registry=str(registry_path),
        action_state_db_path=str(tmp_path / "machine-actions.db"),
    )
    store = ActionIdempotencyStore(settings.action_state_db_path)
    wrapper = ActionWrapper(settings=settings, idempotency_store=store, ssh_factory=factory)
    return wrapper, store, factory, client


def payload(action: str, target: str, params: dict, incident_id: str = "INC-2026-MACH0001") -> dict:
    return {
        "incident_id": incident_id,
        "action": action,
        "target": target,
        "params": params,
    }


def test_machine_wrapper_routes_local_script_and_blocks_cross_machine_fallback(tmp_path, monkeypatch):
    wrapper, store, factory, client = build_wrapper(tmp_path, monkeypatch)
    try:
        local, code = wrapper.execute(
            payload("test.echo", "local-a", {"message": "hello local"})
        )
        assert code == EXIT_OK, local
        assert local["success"] is True
        assert local["target"] == "local-a"
        assert local["result"]["script"] == "local-echo.sh"
        assert local["result"]["stdout_summary"] == "argc=1\nhello local\n"
        assert factory.calls == []

        local_only_on_remote, code = wrapper.execute(
            payload("local.only", "host-a", {})
        )
        assert code == EXIT_UNKNOWN_ACTION
        assert local_only_on_remote["error"]["code"] == "UNKNOWN_ACTION"
        assert factory.calls == []

        remote_only_on_local, code = wrapper.execute(
            payload("remote.only", "local-a", {})
        )
        assert code == EXIT_UNKNOWN_ACTION
        assert remote_only_on_local["error"]["code"] == "UNKNOWN_ACTION"
    finally:
        store.close()


def test_machine_wrapper_ssh_fixed_argv_integrity_and_alias_idempotency(tmp_path, monkeypatch):
    wrapper, store, factory, client = build_wrapper(tmp_path, monkeypatch)
    try:
        message = "hello world;$(id)"
        alias_request = payload(
            "test.echo",
            "prod-a",
            {"message": message},
            incident_id="INC-2026-MACH0002",
        )
        output, code = wrapper.execute(alias_request)
        assert code == EXIT_OK, output
        assert output["success"] is True
        assert output["target"] == "prod-a"
        assert output["result"]["script"] == "echo.sh"
        assert output["result"]["stdout_summary"] == "remote ok\n"
        assert len(factory.calls) == 1
        call = factory.calls[0]
        assert call == {
            "host": "host-a.example.invalid",
            "username": "ops",
            "key_path": "/run/testing/host-a-key",
            "port": 2222,
        }
        assert client.closed is True
        assert [item[0] for item in client.commands] == [
            "sha256sum -- /opt/aiops/echo.sh",
            f"cd -- /opt && bash /opt/aiops/echo.sh '{message}'",
        ]
        assert client.commands[0][1] == 5.0
        assert client.commands[1][1] == 5.0

        canonical_request = payload(
            "test.echo",
            "host-a",
            {"message": message},
            incident_id="INC-2026-MACH0002",
        )
        duplicate, duplicate_code = wrapper.execute(canonical_request)
        assert duplicate_code == EXIT_OK
        assert duplicate["result"]["duplicate"] is True
        assert duplicate["target"] == "prod-a"  # original stored response
        assert factory.calls == [call]
        assert len(client.commands) == 2

        # Disabled and unknown machines fail before any SSH connection.
        disabled, disabled_code = wrapper.execute(
            payload("test.echo", "host-b", {"message": "x"})
        )
        assert disabled_code == EXIT_FORBIDDEN_TARGET
        assert disabled["error"]["code"] == "FORBIDDEN_TARGET"
        ghost, ghost_code = wrapper.execute(
            payload("test.echo", "ghost-host", {"message": "x"})
        )
        assert ghost_code == EXIT_FORBIDDEN_TARGET
        assert len(factory.calls) == 1
    finally:
        store.close()

    catalog = wrapper.catalog()
    assert {item["machine_id"] for item in catalog["machines"]} == {
        "local-a",
        "host-a",
        "host-b",
    }
    remote_metadata = [
        item for item in catalog["machine_actions"] if item["machine_id"] == "host-a"
    ]
    assert {item["name"] for item in remote_metadata} == {
        "test.echo",
        "remote.nohash",
        "remote.only",
    }


def test_machine_wrapper_remote_integrity_and_missing_script(tmp_path, monkeypatch):
    wrapper, store, factory, client = build_wrapper(
        tmp_path / "mismatch",
        monkeypatch,
        digest_override="c" * 64,
    )
    try:
        output, code = wrapper.execute(
            payload("test.echo", "host-a", {"message": "mismatch"})
        )
        assert code == EXIT_EXECUTION_FAILED
        assert output["error"]["code"] == "SCRIPT_INTEGRITY_ERROR"
        assert [item[0] for item in client.commands] == [
            "sha256sum -- /opt/aiops/echo.sh"
        ]
        assert len(factory.calls) == 1
    finally:
        store.close()

    wrapper2, store2, factory2, client2 = build_wrapper(
        tmp_path / "missing",
        monkeypatch,
        missing=True,
    )
    try:
        output, code = wrapper2.execute(payload("remote.nohash", "host-a", {}))
        assert code == EXIT_EXECUTION_FAILED
        assert output["error"]["code"] == "EXECUTION_FAILED"
        assert [item[0] for item in client2.commands] == [
            "test -f -- /opt/aiops/missing.sh"
        ]
        assert client2.closed is True
        assert len(factory2.calls) == 1
    finally:
        store2.close()


def test_machine_config_rejects_invalid_or_ambiguous_registry(tmp_path):
    def write(text: str) -> Path:
        path = tmp_path / f"registry-{abs(hash(text))}.yaml"
        path.write_text(text, encoding="utf-8")
        return path

    with pytest.raises(MachineConfigError, match="unknown fields"):
        load_machine_registry(
            write(
                "schema_version: 1\nmachines:\n"
                "  - machine_id: host-a\n    transport: local\n    unexpected: true\n"
            )
        )
    with pytest.raises(MachineConfigError, match="transport"):
        load_machine_registry(
            write(
                "schema_version: 1\nmachines:\n"
                "  - machine_id: host-a\n    transport: telnet\n"
            )
        )
    with pytest.raises(MachineConfigError, match="used by both"):
        load_machine_registry(
            write(
                "schema_version: 1\nmachines:\n"
                "  - machine_id: host-a\n    address: same.example.invalid\n    transport: ssh\n"
                "  - machine_id: host-b\n    address: same.example.invalid\n    transport: ssh\n"
            )
        )
    with pytest.raises(MachineConfigError, match="ssh_key_env"):
        load_machine_registry(
            write(
                "schema_version: 1\nmachines:\n"
                "  - machine_id: host-a\n    address: host-a.example.invalid\n"
                "    transport: ssh\n    ssh_key_env: not-a-name!\n"
            )
        )

    valid = load_machine_registry(
        write(
            "schema_version: 1\nmachines:\n"
            "  - machine_id: host-a\n    address: host-a.example.invalid\n"
            "    transport: ssh\n    aliases: [prod-a]\n"
        )
    )
    assert valid.resolve("prod-a").machine_id == "host-a"
    assert valid.resolve("host-a.example.invalid").machine_id == "host-a"
    assert valid.resolve("missing") is None
