from __future__ import annotations

import hashlib
import importlib
import io
import json
import sys
from pathlib import Path

import jsonschema
import pytest

from aiops.action_wrapper import (
    EXIT_FORBIDDEN_TARGET,
    EXIT_OK,
    EXIT_UNKNOWN_ACTION,
    EXIT_VALIDATION,
    ActionWrapper,
)
from aiops.config import Settings
from conftest import make_settings

wrapper_cli = importlib.import_module("aiops.action_wrapper.__main__")
REPO_OUTPUT_SCHEMA = (
    Path(__file__).resolve().parents[1]
    / "stackstorm/packs/aiops/schemas/action-wrapper.output.schema.json"
)


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _manifest(tmp_path):
    script = tmp_path / "echo.sh"
    content = (
        "#!/usr/bin/env bash\n"
        f"touch {tmp_path / 'executed.marker'}\n"
        "exit 0\n"
    )
    script.write_text(content, encoding="utf-8")
    digest = _digest(content.encode())
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "scripts": [
                    {
                        "action": "test.echo",
                        "script": str(script),
                        "sha256": digest,
                        "reference": "scripts/echo.sh",
                        "source": "preflight-test",
                        "category": "test",
                        "description": "preflight echo",
                        "risk_level": "medium",
                        "requires_human": True,
                        "auto_execute": False,
                        "read_only": False,
                        "deduplicate": True,
                        "timeout_seconds": 5,
                        "free_text_fields": ["message"],
                        "schema": {
                            "type": "object",
                            "properties": {
                                "message": {
                                    "type": "string",
                                    "minLength": 1,
                                    "maxLength": 100,
                                }
                            },
                            "required": ["message"],
                            "additionalProperties": False,
                        },
                        "argv": [{"param": "message"}],
                    },
                    {
                        "action": "test.strict",
                        "script": str(script),
                        "sha256": digest,
                        "reference": "scripts/echo.sh",
                        "risk_level": "low",
                        "requires_human": False,
                        "auto_execute": False,
                        "read_only": True,
                        "schema": {
                            "type": "object",
                            "properties": {"value": {"type": "string"}},
                            "required": ["value"],
                            "additionalProperties": False,
                        },
                        "argv": [{"param": "value"}],
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    return manifest, tmp_path / "executed.marker", tmp_path / "state.db"


def _payload(action="test.echo", target="local", params=None):
    return {
        "incident_id": "INC-2026-PREFLIGHT",
        "action": action,
        "target": target,
        "params": {"message": "hello"} if params is None else params,
    }


def _assert_output_schema(output):
    schema = json.loads(REPO_OUTPUT_SCHEMA.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(schema).validate(output)


def test_validate_payload_returns_metadata_without_executing(tmp_path):
    manifest, marker, state_db = _manifest(tmp_path)
    settings = make_settings(
        tmp_path,
        script_manifest=str(manifest),
        action_state_db_path="",
    )
    wrapper = ActionWrapper(settings=settings)
    output, code = wrapper.validate_payload(_payload())
    assert code == EXIT_OK, output
    assert output["success"] is True
    assert output["error"] is None
    assert output["incident_id"] == "INC-2026-PREFLIGHT"
    assert output["action"] == "test.echo"
    assert output["target"] == "local"
    assert output["result"] == {
        "valid": True,
        "would_execute": False,
        "action": "test.echo",
        "machine_id": None,
        "risk_level": "medium",
        "requires_human": True,
        "auto_execute": False,
        "read_only": False,
        "deduplicate": True,
        "timeout_seconds": 5.0,
        "category": "test",
        "source_script": "scripts/echo.sh",
    }
    assert not marker.exists()
    assert not state_db.exists()
    _assert_output_schema(output)

    strict = wrapper.validate_payload(_payload("test.strict", params={"value": "ok"}))
    assert strict[1] == EXIT_OK
    assert strict[0]["result"]["read_only"] is True
    assert strict[0]["result"]["source_script"] == "scripts/echo.sh"
    assert not marker.exists()


def test_validate_payload_errors_match_contract_codes(tmp_path):
    manifest, marker, _state_db = _manifest(tmp_path)
    settings = make_settings(
        tmp_path,
        script_manifest=str(manifest),
        action_state_db_path="",
        allowed_targets=("local",),
    )
    wrapper = ActionWrapper(settings=settings)

    invalid = wrapper.validate_payload(_payload(params={"message": ""}))
    assert invalid[1] == EXIT_VALIDATION
    failure = invalid[0]
    assert failure["success"] is False
    assert failure["error"]["code"] == "VALIDATION_ERROR"
    assert failure["error"]["details"]["path"] == "message"
    _assert_output_schema(failure)

    unsafe = wrapper.validate_payload(
        _payload("test.strict", params={"value": "a;rm -rf /"})
    )
    assert unsafe[1] == EXIT_VALIDATION
    assert unsafe[0]["error"]["code"] == "VALIDATION_ERROR"
    assert unsafe[0]["error"]["details"]["path"] == "value"
    assert "rm -rf" not in json.dumps(unsafe[0])

    unknown = wrapper.validate_payload(_payload("does.not.exist"))
    assert unknown[1] == EXIT_UNKNOWN_ACTION
    assert unknown[0]["error"]["code"] == "UNKNOWN_ACTION"

    forbidden = wrapper.validate_payload(_payload(target="remote.example.invalid"))
    assert forbidden[1] == EXIT_FORBIDDEN_TARGET
    assert forbidden[0]["error"]["code"] == "FORBIDDEN_TARGET"

    malformed = wrapper.validate_stdin("{not-json")
    assert malformed[1] == EXIT_VALIDATION
    assert malformed[0]["error"]["code"] == "VALIDATION_ERROR"
    empty = wrapper.validate_stdin("")
    assert empty[1] == EXIT_VALIDATION
    assert not marker.exists()


def test_validate_only_cli_does_not_execute_or_create_state_db(tmp_path, monkeypatch, capsys):
    manifest, marker, state_db = _manifest(tmp_path)
    input_file = tmp_path / "input.json"
    input_file.write_text(json.dumps(_payload()), encoding="utf-8")
    monkeypatch.setenv("AIOPS_SCRIPT_MANIFEST", str(manifest))
    monkeypatch.setenv("AIOPS_ALLOWED_TARGETS", "local")
    monkeypatch.setenv("AIOPS_ACTION_STATE_DB", str(state_db))
    monkeypatch.delenv("AIOPS_MACHINE_REGISTRY", raising=False)
    monkeypatch.setenv("AIOPS_PROD_SCRIPTS_ENABLED", "true")

    code = wrapper_cli.main(["--validate-only", "--input", str(input_file)])
    assert code == EXIT_OK
    output = json.loads(capsys.readouterr().out)
    assert output["success"] is True and output["result"]["valid"] is True
    assert output["result"]["requires_human"] is True
    assert not marker.exists()
    assert not state_db.exists()
    _assert_output_schema(output)

    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(_payload())))
    code = wrapper_cli.main(["--validate-only"])
    assert code == EXIT_OK
    assert json.loads(capsys.readouterr().out)["result"]["would_execute"] is False
    assert not marker.exists()
    assert not state_db.exists()

    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{bad", encoding="utf-8")
    code = wrapper_cli.main(["--validate-only", "--input", str(bad_file)])
    assert code == EXIT_VALIDATION
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "VALIDATION_ERROR"
    with pytest.raises(SystemExit) as exc_info:
        wrapper_cli.main(["--validate-only", "--list-actions"])
    assert exc_info.value.code == 2


def test_validate_payload_machine_routing_and_disabled_machine(tmp_path, monkeypatch):
    manifest, marker, _state_db = _manifest(tmp_path)
    registry = tmp_path / "machines.yaml"
    registry.write_text(
        "schema_version: 1\n"
        "machines:\n"
        "  - machine_id: host-a\n"
        "    name: host-a\n"
        "    address: host-a.example.invalid\n"
        "    transport: local\n"
        "    aliases: [alias-a]\n"
        f"    manifest: {manifest}\n"
        "  - machine_id: host-off\n"
        "    name: host-off\n"
        "    address: host-off.example.invalid\n"
        "    transport: local\n"
        "    enabled: false\n"
        f"    manifest: {manifest}\n",
        encoding="utf-8",
    )
    settings = make_settings(
        tmp_path,
        action_state_db_path="",
        script_manifest="",
        machine_registry=str(registry),
    )
    wrapper = ActionWrapper(settings=settings)
    output, code = wrapper.validate_payload(_payload(target="alias-a"))
    assert code == EXIT_OK, output
    assert output["result"]["machine_id"] == "host-a"
    assert output["target"] == "alias-a"
    assert output["result"]["source_script"] == "scripts/echo.sh"
    disabled = wrapper.validate_payload(_payload(target="host-off"))
    assert disabled[1] == EXIT_FORBIDDEN_TARGET
    assert disabled[0]["error"]["code"] == "FORBIDDEN_TARGET"
    assert disabled[0]["error"]["details"]["machine_id"] == "host-off"
    assert not marker.exists()
