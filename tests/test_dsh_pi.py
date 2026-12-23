from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from aiops.action_wrapper.registry import build_default_registry
from aiops.ai.adapter import OpenClawAdapter
from aiops.ai.client import OpenClawError
from aiops.ai import dsh_pi
from aiops.config import Settings
from aiops.errors import ApiError

from conftest import AI_VALID_OUTPUT


def _context(incident_id: str = "INC-2026-DSH001") -> dict:
    return {
        "incident_id": incident_id,
        "source": "alertmanager",
        "service": "payments",
        "target": "node-1",
        "severity": "high",
        "alert": {"alert_name": "HighErrorRate", "status": "firing"},
        "logs": "",
        "metrics": {},
        "remediation_result": {},
    }


def _valid_output(incident_id: str = "INC-2026-DSH001", **overrides) -> dict:
    data = dict(AI_VALID_OUTPUT)
    data["incident_id"] = incident_id
    data.update(overrides)
    return data


def _fake_binary(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "fake-dsh-pi"
    path.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        "prompt = sys.argv[2] if len(sys.argv) > 2 else ''\n"
        "meta = {\n"
        "  'argv1': sys.argv[1] if len(sys.argv) > 1 else '',\n"
        "  'prompt_has_incident': 'INC-2026-DSH001' in prompt,\n"
        "  'prompt_has_secret': 'secret-token-value' in prompt,\n"
        "  'env_has_token': 'AIOPS_API_TOKEN' in os.environ,\n"
        "  'home': os.environ.get('HOME'),\n"
        "}\n"
        "if os.environ.get('META_OUT'):\n"
        "    open(os.environ['META_OUT'], 'w').write(json.dumps(meta))\n"
        + body,
        encoding="utf-8",
    )
    os.chmod(path, 0o755)
    return path


def test_dsh_pi_client_invokes_binary_redacts_env_and_returns_json(tmp_path):
    output = _valid_output()
    binary = _fake_binary(tmp_path, f"print({json.dumps(output)!r})\n")
    meta_path = tmp_path / "meta.json"
    client = dsh_pi.DshPiClient(
        str(binary),
        home="/home/dsh-test",
        timeout_seconds=10,
        max_output_bytes=4096,
        allowed_actions=["service.restart", "service.status"],
        env={
            "HOME": "/wrong",
            "AIOPS_API_TOKEN": "secret-token-value",
            "AIOPS_NOTIFICATION_HUB_TOKEN": "hub-secret",
            "DSH_PROFILE": "dsh-pi",
            "META_OUT": str(meta_path),
        },
    )
    result = client.request_diagnosis(_context())
    assert result == output
    meta = json.loads(meta_path.read_text())
    assert meta["argv1"] == "-p"
    assert meta["prompt_has_incident"] is True
    assert meta["prompt_has_secret"] is False
    assert meta["env_has_token"] is False
    assert meta["home"] == "/home/dsh-test"


def test_dsh_pi_client_invalid_json_timeout_and_error_redaction(tmp_path):
    invalid = _fake_binary(tmp_path, "print('not-json')\n")
    client = dsh_pi.DshPiClient(str(invalid), timeout_seconds=5)
    with pytest.raises(OpenClawError) as exc_info:
        client.request_diagnosis(_context())
    assert exc_info.value.code == "AI_INVALID_OUTPUT"

    failing = _fake_binary(
        tmp_path,
        "import sys\n"
        "sys.stderr.write('provider failed with key secret-token-value\\n')\n"
        "sys.exit(3)\n",
    )
    client = dsh_pi.DshPiClient(
        str(failing),
        timeout_seconds=5,
        env={"AIOPS_API_TOKEN": "secret-token-value"},
    )
    with pytest.raises(OpenClawError) as exc_info:
        client.request_diagnosis(_context())
    assert exc_info.value.code == "AI_UPSTREAM_ERROR"
    assert "secret-token-value" not in exc_info.value.message
    assert "[REDACTED]" in exc_info.value.message

    slow = _fake_binary(tmp_path, "import time\ntime.sleep(2)\n")
    client = dsh_pi.DshPiClient(str(slow), timeout_seconds=0.2)
    with pytest.raises(OpenClawError) as exc_info:
        client.request_diagnosis(_context())
    assert exc_info.value.code == "AI_TIMEOUT"

    missing = dsh_pi.DshPiClient(str(tmp_path / "does-not-exist"))
    with pytest.raises(OpenClawError) as exc_info:
        missing.request_diagnosis(_context())
    assert exc_info.value.code == "AI_UPSTREAM_ERROR"


def test_dsh_pi_uses_local_policy_during_adapter_review(tmp_path):
    unknown = _valid_output(proposed_action="shell.exec")
    binary = _fake_binary(tmp_path, f"print({json.dumps(unknown)!r})\n")
    registry = build_default_registry(Settings())
    adapter = OpenClawAdapter(
        dsh_pi.DshPiClient(str(binary), timeout_seconds=5, allowed_actions=registry.names()),
        registry=registry,
        settings=Settings(),
    )
    with pytest.raises(ApiError) as exc_info:
        adapter.evaluate(_context())
    assert exc_info.value.code == "AI_UNKNOWN_ACTION"

    escalated = _valid_output(
        proposed_action="service.restart", risk_level="low", require_human=False
    )
    binary2 = _fake_binary(tmp_path, f"print({json.dumps(escalated)!r})\n")
    adapter2 = OpenClawAdapter(
        dsh_pi.DshPiClient(str(binary2), timeout_seconds=5, allowed_actions=registry.names()),
        registry=registry,
        settings=Settings(),
    )
    result = adapter2.evaluate(_context())
    assert result.policy.risk_level == "medium"
    assert result.policy.require_human is True
    assert result.policy.auto_executable is False


def test_dsh_pi_cli_no_write_and_incident_advance_notify(tmp_path, monkeypatch, capsys):
    output = _valid_output()
    binary = _fake_binary(tmp_path, f"print({json.dumps(output)!r})\n")
    context_file = tmp_path / "context.json"
    context_file.write_text(json.dumps(_context()), encoding="utf-8")
    settings = Settings()
    registry = build_default_registry(settings)
    code = dsh_pi.main(
        ["--input", str(context_file), "--no-write", "--binary", str(binary)],
        settings=settings,
        registry=registry,
    )
    assert code == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["written"] is False
    assert printed["diagnosis"]["incident_id"] == "INC-2026-DSH001"
    assert printed["policy"]["risk_level"] == "medium"

    calls = {"transitions": [], "write": None, "notify": None}
    monkeypatch.setattr(
        dsh_pi,
        "_fetch_incident",
        lambda url, token, incident_id, timeout: {
            "incident_id": incident_id,
            "status": "RECEIVED",
            "source": "alertmanager",
            "service": "payments",
            "target": "node-1",
            "severity": "high",
            "alert": {"alert_name": "HighErrorRate"},
        },
    )
    monkeypatch.setattr(
        dsh_pi,
        "_transition_incident",
        lambda url, token, incident_id, target, timeout: calls["transitions"].append(target) or {},
    )
    monkeypatch.setattr(
        dsh_pi,
        "_write_diagnosis",
        lambda url, token, incident_id, payload, timeout: calls.__setitem__(
            "write", payload
        )
        or {
            "incident_id": incident_id,
            "next_status": "AWAITING_HUMAN",
            "approval": {"approval_id": "apr-test-1"},
        },
    )
    monkeypatch.setattr(
        dsh_pi,
        "_send_notification",
        lambda settings_obj, *, incident, output, approval: calls.__setitem__(
            "notify", approval
        )
        or {
            "accepted": True,
            "delivered": True,
            "request_id": "req-1",
            "summary": {"total": 1, "succeeded": 1, "failed": 0},
        },
    )
    code = dsh_pi.main(
        [
            "--incident",
            "INC-2026-DSH001",
            "--api-url",
            "http://api.test",
            "--api-token",
            "service-token-for-test",
            "--advance",
            "--notify",
            "--binary",
            str(binary),
        ],
        settings=settings,
        registry=registry,
    )
    assert code == 0
    printed = json.loads(capsys.readouterr().out)
    assert calls["transitions"] == ["REMEDIATING", "AI_ANALYZING"]
    assert calls["write"]["proposed_action"] == "service.restart"
    assert calls["notify"] == {"approval_id": "apr-test-1"}
    assert printed["written"] is True
    assert printed["write"]["approval_id"] == "apr-test-1"
    assert printed["notification"]["delivered"] is True
    assert "service-token-for-test" not in json.dumps(printed)


def test_dsh_pi_diagnosis_notification_only_uses_generic_hub_fields():
    incident = {
        "incident_id": "INC-2026-DSH001",
        "machine_id": "lanshi-dev",
        "target": "node-1",
        "severity": "high",
        "alert": {"alert_name": "HighErrorRate"},
    }
    output = _valid_output()
    payload = dsh_pi.build_diagnosis_notification(
        incident,
        output,
        dashboard_url="https://aiops.example.invalid/dashboard/",
        channel="default",
    )
    allowed = {"title", "content", "level", "channel", "tags", "metadata", "type"}
    assert set(payload) <= allowed
    assert payload["level"] == "error"
    assert payload["channel"] == "default"
    assert "INC-2026-DSH001" in payload["title"]
    assert "service.restart" in payload["content"]
    assert len(payload["title"]) <= 200
    assert len(payload["content"]) <= 5000
