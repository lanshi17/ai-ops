from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

import pytest

from aiops.action_wrapper import (
    EXIT_CANCELLED,
    EXIT_EXECUTION_FAILED,
    EXIT_FORBIDDEN_TARGET,
    EXIT_OK,
    EXIT_TIMEOUT,
    EXIT_UNKNOWN_ACTION,
    EXIT_VALIDATION,
    ActionContext,
    ActionDefinition,
    ActionError,
    ActionRegistry,
    ActionWrapper,
    build_default_registry,
)
from aiops.action_wrapper.idempotency import ActionIdempotencyStore
from aiops.action_wrapper.registry import build_registry_with_runners

from conftest import make_settings

OUTPUT_KEYS = {"success", "incident_id", "action", "target", "result", "error", "duration_ms"}


def echo_schema() -> dict:
    return {
        "type": "object",
        "properties": {
            "message": {"type": "string", "minLength": 1, "maxLength": 100},
            "count": {"type": "integer", "minimum": 1, "maximum": 5},
        },
        "required": ["message"],
        "additionalProperties": False,
    }


def make_wrapper(tmp_path: Path, registry: ActionRegistry | None = None):
    repo = tmp_path / "repo"
    scripts = repo / "scripts"
    scripts.mkdir(parents=True)
    settings = make_settings(
        tmp_path,
        repository_root=str(repo),
        allowed_targets=("local", "localhost"),
        linux_allowed_hosts=("local", "localhost"),
        action_state_db_path=str(tmp_path / "wrapper_state.db"),
    )
    reg = registry or ActionRegistry()
    store = ActionIdempotencyStore(settings.action_state_db_path)
    wrapper = ActionWrapper(reg, settings=settings, idempotency_store=store)
    return wrapper, reg, settings, repo, scripts


def payload(action: str = "test.echo", target: str = "local", params: dict | None = None, **extra):
    body = {
        "incident_id": "INC-2026-TEST0001",
        "action": action,
        "target": target,
        "params": params if params is not None else {"message": "hello"},
    }
    body.update(extra)
    return body


def register_echo(reg: ActionRegistry, calls_file: Path):
    calls = {"count": 0}

    def handler(ctx: ActionContext):
        calls["count"] += 1
        calls_file.write_text(
            json.dumps({"params": ctx.params, "incident_id": ctx.incident_id, "count": calls["count"]})
        )
        return {"echo": ctx.params["message"], "calls": calls["count"]}

    reg.register(
        ActionDefinition(
            name="test.echo",
            description="echo",
            schema=echo_schema(),
            handler=handler,
            timeout_seconds=2.0,
            risk_level="medium",
            requires_human=True,
        )
    )
    return calls


def test_action_success_output_contract_and_duplicate_idempotency(tmp_path):
    wrapper, registry, settings, repo, scripts = make_wrapper(tmp_path)
    calls = register_echo(registry, tmp_path / "calls.json")
    body = payload()
    output, code = wrapper.execute(body)
    assert code == EXIT_OK
    assert set(output) == OUTPUT_KEYS
    assert output["success"] is True
    assert output["incident_id"] == body["incident_id"]
    assert output["action"] == "test.echo"
    assert output["target"] == "local"
    assert output["error"] is None
    assert output["result"]["echo"] == "hello"
    assert isinstance(output["duration_ms"], (int, float))

    duplicate, dup_code = wrapper.execute(body)
    assert dup_code == EXIT_OK
    assert duplicate["success"] is True
    assert duplicate["result"]["duplicate"] is True
    assert duplicate["result"]["calls"] == 1
    assert calls["count"] == 1

    # Same action with changed params gets a distinct idempotency key.
    changed, changed_code = wrapper.execute(payload(params={"message": "changed"}))
    assert changed_code == EXIT_OK
    assert calls["count"] == 2


def test_action_validation_and_error_exit_codes(tmp_path):
    wrapper, registry, *_ = make_wrapper(tmp_path)
    register_echo(registry, tmp_path / "calls.json")

    invalid, code = wrapper.execute(payload(extra="nope"))
    assert code == EXIT_VALIDATION
    assert set(invalid) == OUTPUT_KEYS
    assert invalid["success"] is False
    assert invalid["error"]["code"] == "VALIDATION_ERROR"

    missing, code = wrapper.execute({"incident_id": "INC-1", "action": "test.echo"})
    assert code == EXIT_VALIDATION

    unknown, code = wrapper.execute(payload(action="missing.action"))
    assert code == EXIT_UNKNOWN_ACTION
    assert unknown["error"]["code"] == "UNKNOWN_ACTION"

    forbidden, code = wrapper.execute(payload(target="prod-db-1"))
    assert code == EXIT_FORBIDDEN_TARGET
    assert forbidden["error"]["code"] == "FORBIDDEN_TARGET"

    extra_params, code = wrapper.execute(payload(params={"message": "hi", "extra": 1}))
    assert code == EXIT_VALIDATION
    assert extra_params["error"]["code"] == "VALIDATION_ERROR"

    wrong_type, code = wrapper.execute(payload(params={"message": "hi", "count": "x"}))
    assert code == EXIT_VALIDATION

    bad_json_output, code = wrapper.execute_stdin("{not json")
    assert code == EXIT_VALIDATION
    assert set(bad_json_output) == OUTPUT_KEYS
    assert bad_json_output["error"]["code"] == "VALIDATION_ERROR"

    unsafe_action = ActionDefinition(
        name="test.unsafe",
        description="unsafe",
        schema={
            "type": "object",
            "properties": {"arg": {"type": "string"}},
            "required": ["arg"],
            "additionalProperties": False,
        },
        handler=lambda ctx: {"ok": True},
    )
    registry.register(unsafe_action)
    shell, shell_code = wrapper.execute(payload(action="test.unsafe", params={"arg": "x; rm -rf /"}))
    assert shell_code == EXIT_VALIDATION
    assert shell["error"]["code"] == "VALIDATION_ERROR"

    shell_target, target_code = wrapper.execute(payload(target="local;id"))
    assert target_code == EXIT_VALIDATION

    free_text = ActionDefinition(
        name="test.free",
        description="free text",
        schema={
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
            "additionalProperties": False,
        },
        handler=lambda ctx: {"text": ctx.params["text"]},
        free_text_fields=frozenset({"text"}),
    )
    registry.register(free_text)
    free_output, free_code = wrapper.execute(
        payload(action="test.free", params={"text": "hello; $not-shell"})
    )
    assert free_code == EXIT_OK
    assert free_output["result"]["text"] == "hello; $not-shell"


def test_timeout_nonzero_health_check_and_failure_idempotency(tmp_path):
    wrapper, registry, *_ = make_wrapper(tmp_path)

    def slow(ctx: ActionContext):
        time.sleep(2)
        return {"done": True}

    registry.register(
        ActionDefinition(
            name="test.slow",
            description="slow",
            schema={"type": "object", "properties": {}, "additionalProperties": False},
            handler=slow,
            timeout_seconds=0.1,
        )
    )
    started = time.monotonic()
    output, code = wrapper.execute(payload(action="test.slow", params={}))
    elapsed = time.monotonic() - started
    assert code == EXIT_TIMEOUT
    assert output["error"]["code"] == "TIMEOUT"
    assert elapsed < 1.0

    fail_count = {"count": 0}

    def failing(ctx: ActionContext):
        fail_count["count"] += 1
        raise ActionError("SCRIPT_FAILED", "boom", details={"exit_code": 7})

    registry.register(
        ActionDefinition(
            name="test.fail",
            description="fail",
            schema={"type": "object", "properties": {}, "additionalProperties": False},
            handler=failing,
            timeout_seconds=1.0,
        )
    )
    failed, fail_code = wrapper.execute(payload(action="test.fail", params={}))
    assert fail_code == EXIT_EXECUTION_FAILED
    assert failed["error"]["code"] == "SCRIPT_FAILED"
    assert failed["error"]["details"]["exit_code"] == 7
    failed_again, fail_again_code = wrapper.execute(payload(action="test.fail", params={}))
    assert fail_again_code == EXIT_EXECUTION_FAILED
    assert failed_again["result"]["duplicate"] is True
    assert fail_count["count"] == 1

    registry.register(
        ActionDefinition(
            name="test.health",
            description="health",
            schema={"type": "object", "properties": {}, "additionalProperties": False},
            handler=lambda ctx: {"ran": True},
            health_check=lambda ctx: {"healthy": False, "state": "failed"},
            timeout_seconds=1.0,
        )
    )
    unhealthy, health_code = wrapper.execute(payload(action="test.health", params={}))
    assert health_code == EXIT_EXECUTION_FAILED
    assert unhealthy["success"] is False
    assert unhealthy["error"]["code"] == "HEALTH_CHECK_FAILED"
    assert unhealthy["result"]["ran"] is True
    assert unhealthy["result"]["health_check"]["healthy"] is False


def test_cancelled_action_has_distinct_exit_code_and_no_side_effect(tmp_path):
    import threading

    wrapper, registry, *_ = make_wrapper(tmp_path)
    calls = register_echo(registry, tmp_path / "cancelled_calls.json")
    cancel_event = threading.Event()
    cancel_event.set()
    output, code = wrapper.execute(payload(), cancel_event=cancel_event)
    assert code == EXIT_CANCELLED
    assert output["success"] is False
    assert output["error"]["code"] == "CANCELLED"
    assert set(output) == OUTPUT_KEYS
    assert calls["count"] == 0


def test_registry_declares_timeout_retry_idempotency_and_health_check(tmp_path):
    wrapper, registry, settings, *_ = make_wrapper(tmp_path)
    register_echo(registry, tmp_path / "metadata_calls.json")
    built = build_default_registry(settings)
    for item in built.describe():
        assert isinstance(item["timeout_seconds"], (int, float))
        assert item["retry_policy"]["decided_by"] == "stackstorm"
        assert item["retry_policy"]["max_attempts"] >= 1
        assert "idempotency_key" in item
        assert "health_check" in item
    restart = next(item for item in built.describe() if item["name"] == "service.restart")
    assert restart["idempotency_key"] is not None
    assert restart["health_check"] is True


def test_registered_scripts_wrapper_and_metachar_safety(tmp_path, monkeypatch):
    wrapper, registry, settings, repo, scripts = make_wrapper(tmp_path)
    log = tmp_path / "notify_args.jsonl"
    monkeypatch.setenv("FAKE_NOTIFY_LOG", str(log))
    notify_script = scripts / "notify.sh"
    notify_script.write_text(
        "#!/usr/bin/env bash\n"
        "set -eu\n"
        "python3 - \"$@\" <<'PY' >> \"$FAKE_NOTIFY_LOG\"\n"
        "import json, sys\n"
        "print(json.dumps(sys.argv[1:]))\n"
        "PY\n"
        "echo notified\n",
        encoding="utf-8",
    )
    deploy_script = scripts / "deploy.sh"
    deploy_script.write_text("#!/usr/bin/env bash\necho deploy-broken >&2\nexit 7\n", encoding="utf-8")
    (scripts / "init-certbot.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    (scripts / "ufw-cloudflare.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    (scripts / "upgrade-mihomo.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")

    default_registry = build_default_registry(settings)
    names = default_registry.names()
    for expected in (
        "service.restart",
        "docker.restart",
        "k8s.deployment.restart",
        "notify.send",
        "deploy.run",
        "certbot.init",
        "firewall.cloudflare_sync",
        "mihomo.upgrade",
    ):
        assert expected in names
    script_meta = {item["name"]: item for item in default_registry.describe()}
    assert script_meta["deploy.run"]["source_script"] == "scripts/deploy.sh"
    assert script_meta["deploy.run"]["requires_human"] is True
    assert script_meta["notify.send"]["risk_level"] == "low"

    script_wrapper = ActionWrapper(
        default_registry,
        settings=settings,
        idempotency_store=ActionIdempotencyStore(settings.action_state_db_path),
    )
    payload_body = payload(
        action="notify.send",
        params={
            "level": "info",
            "title": "Hello; $(touch should-not-exist)",
            "content": "line with $HOME and ; echo safe",
        },
    )
    first, code = script_wrapper.execute(payload_body)
    assert code == EXIT_OK, first
    assert first["success"] is True
    assert first["result"]["script"] == "notify.sh"
    assert first["result"]["exit_code"] == 0
    assert first["result"]["stdout_summary"].strip() == "notified"
    logged = [json.loads(line) for line in log.read_text().splitlines()]
    assert logged == [[
        "info",
        "Hello; $(touch should-not-exist)",
        "line with $HOME and ; echo safe",
    ]]
    duplicate, dup_code = script_wrapper.execute(payload_body)
    assert dup_code == EXIT_OK
    assert duplicate["result"]["duplicate"] is True
    assert len(log.read_text().splitlines()) == 1

    broken, broken_code = script_wrapper.execute(
        payload(action="deploy.run", params={"init": True})
    )
    assert broken_code == EXIT_EXECUTION_FAILED
    assert broken["error"]["code"] == "SCRIPT_FAILED"
    assert broken["error"]["details"]["exit_code"] == 7
    assert "deploy-broken" in broken["error"]["details"]["stderr_summary"]


def test_cli_outputs_single_json_and_lists_actions(tmp_path):
    import subprocess

    repo = tmp_path / "repo"
    scripts = repo / "scripts"
    scripts.mkdir(parents=True)
    log = tmp_path / "cli_args.log"
    (scripts / "notify.sh").write_text(
        "#!/usr/bin/env bash\necho \"$@\" >> \"$FAKE_NOTIFY_LOG\"\necho ok\n",
        encoding="utf-8",
    )
    env = {
        **os.environ,
        "AIOPS_REPOSITORY_ROOT": str(repo),
        "AIOPS_ACTION_STATE_DB": str(tmp_path / "cli_state.db"),
        "AIOPS_ALLOWED_TARGETS": "local",
        "FAKE_NOTIFY_LOG": str(log),
    }
    body = payload(
        action="notify.send",
        params={"level": "info", "title": "CLI test", "content": "works"},
    )
    completed = subprocess.run(
        [sys.executable, "-m", "aiops.action_wrapper"],
        input=json.dumps(body),
        capture_output=True,
        text=True,
        env=env,
        timeout=20,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    lines = [line for line in completed.stdout.splitlines() if line.strip()]
    assert len(lines) == 1
    parsed = json.loads(lines[0])
    assert parsed["success"] is True
    assert set(parsed) == OUTPUT_KEYS

    listing = subprocess.run(
        [sys.executable, "-m", "aiops.action_wrapper", "--list-actions"],
        capture_output=True,
        text=True,
        env=env,
        timeout=20,
        check=False,
    )
    assert listing.returncode == 0
    data = json.loads(listing.stdout)
    names = {item["name"] for item in data["actions"]}
    assert "service.restart" in names
    assert "notify.send" in names


class FakeLinuxRunner:
    def __init__(self, healthy: bool = True):
        self.healthy = healthy
        self.restarted = []

    def restart_service(self, target, service, timeout=30):
        self.restarted.append((target, service, timeout))
        return {"host": target, "service": service, "operation": "restart", "exit_code": 0}

    def service_status(self, target, service, timeout=15):
        return {"host": target, "service": service, "healthy": self.healthy, "state": "active" if self.healthy else "failed"}


def test_builtin_service_action_with_fake_runner_and_health_check(tmp_path):
    fake = FakeLinuxRunner(healthy=True)
    settings = make_settings(
        tmp_path,
        repository_root=str(Path(__file__).resolve().parents[1]),
        allowed_targets=("localhost", "local"),
        linux_allowed_hosts=("localhost", "local"),
        action_state_db_path=str(tmp_path / "runner_state.db"),
    )
    registry = build_registry_with_runners(linux_runner=fake, settings=settings)
    wrapper = ActionWrapper(
        registry,
        settings=settings,
        idempotency_store=ActionIdempotencyStore(settings.action_state_db_path),
    )
    body = payload(
        action="service.restart",
        target="localhost",
        params={"service": "nginx"},
    )
    output, code = wrapper.execute(body)
    assert code == EXIT_OK, output
    assert output["result"]["service"] == "nginx"
    assert output["result"]["health_check"]["healthy"] is True
    assert fake.restarted

    unhealthy = FakeLinuxRunner(healthy=False)
    registry2 = build_registry_with_runners(linux_runner=unhealthy, settings=settings)
    wrapper2 = ActionWrapper(
        registry2,
        settings=settings,
        idempotency_store=ActionIdempotencyStore(str(tmp_path / "runner_state2.db")),
    )
    output2, code2 = wrapper2.execute(
        payload(
            action="service.restart",
            target="localhost",
            params={"service": "nginx"},
        )
    )
    assert code2 == EXIT_EXECUTION_FAILED
    assert output2["error"]["code"] == "HEALTH_CHECK_FAILED"
