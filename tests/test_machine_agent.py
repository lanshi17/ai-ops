from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest
import yaml

from aiops import machine_agent
from aiops.machine_agent import (
    AgentConfig,
    AgentConfigError,
    load_config,
    run_daemon,
    run_heartbeat_cycle,
    run_once,
    run_report_cycle,
)
from aiops.machine_report import UploadError

REPO = Path(__file__).resolve().parents[1]


def _config(**overrides) -> AgentConfig:
    values = {
        "machine_id": "lanshi-dev",
        "api_url": "http://api.test",
        "token_env": "TEST_AGENT_TOKEN",
        "manifest_path": "/config/scripts-manifest.yaml",
        "policy_path": "/config/scripts-inventory-policy.yaml",
        "machine_registry": None,
        "report_interval": 10.0,
        "heartbeat_interval": 3.0,
        "request_timeout": 5.0,
    }
    values.update(overrides)
    return AgentConfig(**values)


def _set_agent_env(monkeypatch):
    monkeypatch.setenv("AIOPS_MACHINE_ID", "lanshi-dev")
    monkeypatch.setenv("AIOPS_INCIDENT_API_URL", "https://railway.example.invalid/")
    monkeypatch.setenv("AIOPS_API_TOKEN", "synthetic-agent-token")
    monkeypatch.setenv("AIOPS_SCRIPT_MANIFEST", "/config/scripts-manifest.yaml")
    monkeypatch.setenv(
        "AIOPS_SCRIPT_INVENTORY_POLICY", "/config/scripts-inventory-policy.yaml"
    )
    monkeypatch.delenv("AIOPS_AGENT_REPORT_INTERVAL_SECONDS", raising=False)
    monkeypatch.delenv("AIOPS_AGENT_HEARTBEAT_INTERVAL_SECONDS", raising=False)
    monkeypatch.delenv("AIOPS_AGENT_REQUEST_TIMEOUT_SECONDS", raising=False)
    monkeypatch.delenv("AIOPS_AGENT_ONCE", raising=False)


def test_agent_config_defaults_flags_and_validation(tmp_path, monkeypatch):
    _set_agent_env(monkeypatch)
    parser = machine_agent._build_parser()
    config = load_config(parser.parse_args([]))
    assert config == AgentConfig(
        machine_id="lanshi-dev",
        api_url="https://railway.example.invalid",
        token_env="AIOPS_API_TOKEN",
        manifest_path="/config/scripts-manifest.yaml",
        policy_path="/config/scripts-inventory-policy.yaml",
        machine_registry=None,
        report_interval=1800.0,
        heartbeat_interval=120.0,
        request_timeout=15.0,
    )
    monkeypatch.setenv("OTHER_TOKEN", "synthetic-other-token")
    custom = load_config(
        parser.parse_args(
            [
                "--machine-id",
                "lab",
                "--api-url",
                "http://railway.local",
                "--api-token-env",
                "OTHER_TOKEN",
                "--manifest",
                "/tmp/m.yaml",
                "--policy",
                "/tmp/p.yaml",
                "--machine-registry",
                "/tmp/machines.yaml",
                "--report-interval",
                "30",
                "--heartbeat-interval",
                "5",
                "--request-timeout",
                "2.5",
            ]
        )
    )
    assert custom.machine_id == "lab"
    assert custom.api_url == "http://railway.local"
    assert custom.manifest_path == "/tmp/m.yaml"
    assert custom.policy_path == "/tmp/p.yaml"
    assert custom.machine_registry == "/tmp/machines.yaml"
    assert custom.report_interval == 30.0
    assert custom.heartbeat_interval == 5.0
    assert custom.request_timeout == 2.5

    with pytest.raises(AgentConfigError, match="machine_id"):
        load_config(parser.parse_args(["--machine-id", "Bad ID"]))
    monkeypatch.setenv("AIOPS_AGENT_REPORT_INTERVAL_SECONDS", "0")
    with pytest.raises(AgentConfigError, match="INTERVAL"):
        load_config(parser.parse_args([]))
    monkeypatch.setenv("AIOPS_AGENT_REPORT_INTERVAL_SECONDS", "not-a-number")
    with pytest.raises(AgentConfigError, match="INTERVAL"):
        load_config(parser.parse_args([]))
    monkeypatch.delenv("AIOPS_AGENT_REPORT_INTERVAL_SECONDS")
    monkeypatch.delenv("AIOPS_API_TOKEN")
    with pytest.raises(AgentConfigError, match="AIOPS_API_TOKEN"):
        load_config(parser.parse_args([]))
    monkeypatch.setenv("AIOPS_API_TOKEN", "synthetic-agent-token")
    monkeypatch.delenv("AIOPS_INCIDENT_API_URL")
    with pytest.raises(AgentConfigError, match="AIOPS_INCIDENT_API_URL"):
        load_config(parser.parse_args([]))


def test_run_once_report_and_heartbeat_events_are_sanitized(monkeypatch, capsys):
    monkeypatch.setenv("TEST_AGENT_TOKEN", "synthetic-secret-token")
    calls: list[dict] = []

    def fake_build(**kwargs):
        calls.append({"kind": "build", **kwargs})
        return {
            "machine_id": kwargs["machine_id"],
            "ok": False,
            "inventory_ok": True,
            "runtime_ok": False,
            "secret_ok": False,
            "counts": {
                "scanned": 120,
                "managed": 18,
                "ignored": 102,
                "duplicate": 0,
                "unmanaged": 0,
                "unreadable": 1,
                "manifest_ok": 21,
                "duplicate_groups": 9,
                "unreviewed_duplicate_groups": 0,
            },
            "action_catalog": [{"name": "test.echo"}] * 21,
            "runtime_bindings": {"uncovered_references": [{"unit": "x"}]},
            "secret_scan": {"findings_count": 4},
        }

    def fake_upload(report, *, api_url, token, timeout):
        calls.append({"kind": "upload", "api_url": api_url, "token": token})
        return {
            "snapshot_id": 7,
            "inventory_changes": {"summary": {"available": True, "changed": False}},
        }

    def fake_audit(report):
        calls.append({"kind": "audit"})
        return [{"fingerprint": "x"}]

    def fake_emit(incidents, *, api_url, token, timeout):
        calls.append({"kind": "emit", "count": len(incidents)})
        return {"total": 5, "created": 0, "deduplicated": 5}

    def fake_heartbeat(machine_id, *, api_url, token, timeout):
        calls.append({"kind": "heartbeat", "machine_id": machine_id, "api_url": api_url})
        return {
            "machine_id": machine_id,
            "status": "online",
            "last_seen_at": "2026-12-22T15:10:00.000000Z",
        }

    monkeypatch.setattr(machine_agent, "build_machine_report", fake_build)
    monkeypatch.setattr(machine_agent, "upload_machine_report", fake_upload)
    monkeypatch.setattr(machine_agent, "build_audit_incidents", fake_audit)
    monkeypatch.setattr(machine_agent, "emit_machine_incidents", fake_emit)
    monkeypatch.setattr(machine_agent, "send_machine_heartbeat", fake_heartbeat)
    code = run_once(_config())
    assert code == machine_agent.EXIT_OK
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert [line["event"] for line in lines] == ["report", "heartbeat"]
    report = lines[0]
    assert report["ok"] is False and report["uploaded"] is True
    assert report["snapshot_id"] == 7
    assert report["counts"]["scanned"] == 120
    assert report["action_catalog_count"] == 21
    assert report["runtime_uncovered_count"] == 1
    assert report["masked_findings_count"] == 4
    assert report["incidents"] == {"total": 5, "created": 0, "deduplicated": 5}
    assert report["inventory_changes"] == {"available": True, "changed": False}
    assert lines[1]["status"] == "online"
    assert calls[0]["kind"] == "build"
    assert calls[0]["roots"] == []
    assert calls[1]["kind"] == "upload"
    assert calls[2]["kind"] == "audit"
    assert calls[3]["kind"] == "emit"
    assert calls[4]["kind"] == "heartbeat"
    rendered = json.dumps(lines)
    assert "synthetic-secret-token" not in rendered
    assert "/config/" not in rendered and "/home/" not in rendered


def test_agent_redacts_tokens_in_upload_and_heartbeat_errors(monkeypatch, capsys):
    monkeypatch.setenv("TEST_AGENT_TOKEN", "synthetic-secret-token")

    def fake_build(**kwargs):
        return {
            "machine_id": kwargs["machine_id"],
            "ok": True,
            "inventory_ok": True,
            "runtime_ok": True,
            "secret_ok": True,
            "counts": {},
            "action_catalog": [],
            "runtime_bindings": {},
            "secret_scan": {},
        }

    def fake_upload(report, *, api_url, token, timeout):
        raise UploadError(
            "UNAUTHORIZED", "server rejected synthetic-secret-token", 401
        )

    def fake_heartbeat(machine_id, *, api_url, token, timeout):
        return {"machine_id": machine_id, "status": "online", "last_seen_at": "x"}

    monkeypatch.setattr(machine_agent, "build_machine_report", fake_build)
    monkeypatch.setattr(machine_agent, "upload_machine_report", fake_upload)
    monkeypatch.setattr(machine_agent, "send_machine_heartbeat", fake_heartbeat)
    code = run_once(_config())
    assert code == machine_agent.EXIT_RUNTIME
    output = capsys.readouterr().out
    assert "synthetic-secret-token" not in output
    lines = [json.loads(line) for line in output.splitlines()]
    assert [line["event"] for line in lines] == ["report_error", "heartbeat"]
    assert lines[0]["error"]["code"] == "UNAUTHORIZED"
    assert lines[0]["error"]["status_code"] == 401
    assert "[REDACTED]" in lines[0]["error"]["message"]

    def fake_upload_ok(report, *, api_url, token, timeout):
        return {"snapshot_id": 1, "inventory_changes": {"summary": {}}}

    def fake_emit_ok(incidents, *, api_url, token, timeout):
        return {"total": 0, "created": 0, "deduplicated": 0}

    def fake_heartbeat_fail(machine_id, *, api_url, token, timeout):
        raise UploadError(
            "UNAVAILABLE", "heartbeat failed synthetic-secret-token", 503
        )

    monkeypatch.setattr(machine_agent, "upload_machine_report", fake_upload_ok)
    monkeypatch.setattr(machine_agent, "emit_machine_incidents", fake_emit_ok)
    monkeypatch.setattr(machine_agent, "build_audit_incidents", lambda report: [])
    monkeypatch.setattr(
        machine_agent, "send_machine_heartbeat", fake_heartbeat_fail
    )
    code = run_once(_config())
    assert code == machine_agent.EXIT_RUNTIME
    output = capsys.readouterr().out
    assert "synthetic-secret-token" not in output
    lines = [json.loads(line) for line in output.splitlines()]
    assert [line["event"] for line in lines] == ["report", "heartbeat_error"]
    assert lines[1]["error"]["code"] == "UNAVAILABLE"
    assert lines[1]["error"]["status_code"] == 503


def test_agent_cycle_reports_config_error_without_token(monkeypatch, capsys):
    monkeypatch.delenv("TEST_AGENT_TOKEN", raising=False)
    code = run_report_cycle(_config())
    assert code == machine_agent.EXIT_RUNTIME
    line = json.loads(capsys.readouterr().out)
    assert line["event"] == "report_error"
    assert line["error"]["code"] == "REPORT_ERROR"
    assert "TEST_AGENT_TOKEN" in line["error"]["message"]


def test_agent_daemon_scheduling_and_early_failure(monkeypatch):
    class StopClock:
        def __init__(self, stop_at: float):
            self.t = 0.0
            self.stop_at = stop_at

        def __call__(self) -> float:
            return self.t

        def is_set(self) -> bool:
            return self.t >= self.stop_at

        def wait(self, timeout: float) -> bool:
            self.t += timeout
            return self.is_set()

    events: list[str] = []
    clock = StopClock(10.5)
    config = _config(report_interval=10.0, heartbeat_interval=3.0)
    code = run_daemon(
        config,
        stop_event=clock,
        clock=clock,
        on_report=lambda cfg: events.append("report") or 0,
        on_heartbeat=lambda cfg: events.append("heartbeat") or 0,
    )
    assert code == machine_agent.EXIT_OK
    assert events == [
        "report",
        "heartbeat",
        "heartbeat",
        "heartbeat",
        "heartbeat",
        "report",
    ]

    failure_events: list[str] = []
    code = run_daemon(
        config,
        stop_event=StopClock(100.0),
        clock=StopClock(100.0),
        on_report=lambda cfg: failure_events.append("report") or 1,
        on_heartbeat=lambda cfg: failure_events.append("heartbeat") or 0,
    )
    assert code == machine_agent.EXIT_RUNTIME
    assert failure_events == ["report"]


def test_agent_cli_main_once_and_validation(monkeypatch, capsys):
    _set_agent_env(monkeypatch)
    seen: list[AgentConfig] = []

    def fake_once(config):
        seen.append(config)
        return machine_agent.EXIT_OK

    monkeypatch.setattr(machine_agent, "run_once", fake_once)
    monkeypatch.setattr(machine_agent.signal, "signal", lambda *args: None)
    assert machine_agent.main(["--once"]) == machine_agent.EXIT_OK
    assert len(seen) == 1
    assert seen[0].machine_id == "lanshi-dev"
    assert seen[0].report_interval == 1800.0

    daemon_calls: list[object] = []
    monkeypatch.setattr(
        machine_agent,
        "run_daemon",
        lambda config, *, stop_event=None: daemon_calls.append(stop_event) or 0,
    )
    assert machine_agent.main([]) == machine_agent.EXIT_OK
    assert len(daemon_calls) == 1 and daemon_calls[0] is not None

    monkeypatch.delenv("AIOPS_MACHINE_ID")
    assert machine_agent.main(["--once"]) == machine_agent.EXIT_USAGE
    error = json.loads(capsys.readouterr().out)
    assert error["ok"] is False and error["error"]["code"] == "CONFIG_ERROR"
    monkeypatch.setenv("AIOPS_MACHINE_ID", "lanshi-dev")
    monkeypatch.setenv("AIOPS_AGENT_ONCE", "not-bool")
    assert machine_agent.main([]) == machine_agent.EXIT_USAGE
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "CONFIG_ERROR"


def test_agent_container_assets_and_dockerfile_are_read_only_safe():
    entrypoint = REPO / "deploy" / "agent" / "entrypoint.sh"
    assert entrypoint.is_file()
    assert os.access(entrypoint, os.X_OK)
    text = entrypoint.read_text(encoding="utf-8")
    assert 'exec python -m aiops.workers.machine_agent "$@"' in text
    syntax = subprocess.run(
        ["sh", "-n", str(entrypoint)],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert syntax.returncode == 0, syntax.stderr
    dockerfile = (REPO / "deploy" / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY deploy/agent/entrypoint.sh /app/deploy/agent/entrypoint.sh" in dockerfile
    assert "chmod +x /app/deploy/entrypoint.sh /app/deploy/agent/entrypoint.sh" in dockerfile
    assert "RUN python -m venv --copies --system-site-packages /app/.venv" in dockerfile
    assert 'ENV PATH="/app/.venv/bin:' in dockerfile
    assert "USER aiops" in dockerfile
    dockerignore = (REPO / ".dockerignore").read_text(encoding="utf-8")
    for line in ("data", ".env", "*.env", "linxi-chat-secrets.env"):
        assert line in dockerignore.splitlines()

    compose_path = REPO / "deploy" / "agent" / "docker-compose.example.yml"
    compose_text = compose_path.read_text(encoding="utf-8")
    compose = yaml.safe_load(compose_text)
    service = compose["services"]["aiops-agent"]
    assert service["build"]["context"] == "../.."
    assert service["build"]["dockerfile"] == "deploy/Dockerfile"
    assert service["command"] == ["/app/deploy/agent/entrypoint.sh"]
    assert service["env_file"] == ["../../data/agent.env"]
    assert service["user"] == "${AIOPS_AGENT_UID:-1000}:${AIOPS_AGENT_GID:-1000}"
    assert service["read_only"] is True
    assert "ALL" in service["cap_drop"]
    assert "no-new-privileges:true" in service["security_opt"]
    assert service["tmpfs"]
    assert "ports" not in service
    assert "privileged" not in service
    assert "/var/run/docker.sock" not in compose_text
    assert "docker.sock" not in compose_text
    for volume in service["volumes"]:
        assert volume.endswith(":ro"), volume
    assert any(
        "../../data/agent-config:/config:ro" == volume
        for volume in service["volumes"]
    )
    assert service["healthcheck"] == {"disable": True}
    assert service["logging"] == {
        "driver": "json-file",
        "options": {"max-size": "10m", "max-file": "3"},
    }

    env_example = (REPO / "deploy" / "agent" / "agent.env.example").read_text(
        encoding="utf-8"
    )
    for expected in (
        "AIOPS_MACHINE_ID=lanshi-dev",
        "AIOPS_INCIDENT_API_URL=https://replace-with-railway-domain",
        "AIOPS_API_TOKEN=replace-via-local-secret-manager",
        "AIOPS_SCRIPT_MANIFEST=/config/scripts-manifest.yaml",
        "AIOPS_SCRIPT_INVENTORY_POLICY=/config/scripts-inventory-policy.yaml",
        "AIOPS_AGENT_REPORT_INTERVAL_SECONDS=1800",
        "AIOPS_AGENT_HEARTBEAT_INTERVAL_SECONDS=120",
    ):
        assert expected in env_example
