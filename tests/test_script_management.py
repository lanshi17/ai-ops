from __future__ import annotations

import json
from pathlib import Path

import pytest

from aiops.action_wrapper import (
    EXIT_EXECUTION_FAILED,
    EXIT_OK,
    EXIT_VALIDATION,
    ActionWrapper,
    build_default_registry,
)
from aiops.action_wrapper.idempotency import ActionIdempotencyStore
from aiops.action_wrapper.script_manifest import (
    ScriptManifestError,
    file_sha256,
    load_script_manifest,
)
from aiops.script_inventory import main as inventory_main

from conftest import make_settings

OUTPUT_KEYS = {"success", "incident_id", "action", "target", "result", "error", "duration_ms"}


def write_manifest(path: Path, document: dict) -> Path:
    path.write_text(json.dumps(document, ensure_ascii=False), encoding="utf-8")
    return path


def payload(action: str, params: dict, target: str = "local") -> dict:
    return {
        "incident_id": "INC-2026-SCRIPT0001",
        "action": action,
        "target": target,
        "params": params,
    }


def test_manifest_overrides_builtin_path_integrity_and_metadata(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    script = tmp_path / "lib" / "notify.sh"
    script.parent.mkdir()
    script.write_text(
        "#!/usr/bin/env bash\n"
        "printf '%s\\n' \"$@\" > \"$TEST_MARKER\"\n"
        "echo notified\n",
        encoding="utf-8",
    )
    marker = tmp_path / "args.log"
    monkeypatch.setenv("TEST_MARKER", str(marker))
    manifest = write_manifest(
        tmp_path / "scripts-manifest.yaml",
        {
            "schema_version": 1,
            "scripts": [
                {
                    "action": "notify.send",
                    "script": "lib/notify.sh",
                    "sha256": file_sha256(script),
                    "reference": "deploy/notify.sh",
                    "source": "test-host",
                    "category": "vps-infra",
                    "description": "Host notify script",
                }
            ],
        },
    )
    settings = make_settings(
        tmp_path,
        repository_root=str(repo),
        script_manifest=str(manifest),
    )
    registry = build_default_registry(settings)
    metadata = next(item for item in registry.describe() if item["name"] == "notify.send")
    assert metadata["source_script"] == "deploy/notify.sh"
    assert metadata["category"] == "vps-infra"
    assert metadata["description"] == "Host notify script"
    wrapper = ActionWrapper(
        registry,
        settings=settings,
        idempotency_store=ActionIdempotencyStore(settings.action_state_db_path),
    )
    body = payload(
        "notify.send",
        {"level": "info", "title": "hello; $(safe)", "content": "line $HOME"},
    )
    output, code = wrapper.execute(body)
    assert code == EXIT_OK, output
    assert set(output) == OUTPUT_KEYS
    assert output["success"] is True
    assert output["result"]["script"] == "notify.sh"
    assert output["result"]["exit_code"] == 0
    assert output["result"]["stdout_summary"].strip() == "notified"
    assert marker.read_text(encoding="utf-8").splitlines() == [
        "info",
        "hello; $(safe)",
        "line $HOME",
    ]
    duplicate, duplicate_code = wrapper.execute(body)
    assert duplicate_code == EXIT_OK
    assert duplicate["result"]["duplicate"] is True
    assert len(marker.read_text(encoding="utf-8").splitlines()) == 3

    script.write_text(script.read_text(encoding="utf-8") + "# drift\n", encoding="utf-8")
    drift_body = dict(body, incident_id="INC-2026-SCRIPT0002")
    drift, drift_code = wrapper.execute(drift_body)
    assert drift_code == EXIT_EXECUTION_FAILED
    assert drift["error"]["code"] == "SCRIPT_INTEGRITY_ERROR"
    assert drift["error"]["details"]["script"] == "notify.sh"
    assert len(marker.read_text(encoding="utf-8").splitlines()) == 3

    script.unlink()
    missing_body = dict(body, incident_id="INC-2026-SCRIPT0003")
    missing, missing_code = wrapper.execute(missing_body)
    assert missing_code == EXIT_EXECUTION_FAILED
    assert missing["error"]["code"] == "EXECUTION_FAILED"


def test_manifest_custom_action_argv_flags_and_validation(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    script = tmp_path / "check.sh"
    script.write_text(
        "#!/usr/bin/env bash\nprintf '%s\\n' \"$@\" > \"$TEST_MARKER\"\necho checked\n",
        encoding="utf-8",
    )
    marker = tmp_path / "argv.log"
    monkeypatch.setenv("TEST_MARKER", str(marker))
    manifest = write_manifest(
        tmp_path / "scripts-manifest.yaml",
        {
            "schema_version": 1,
            "scripts": [
                {
                    "action": "check.custom",
                    "script": "check.sh",
                    "sha256": file_sha256(script),
                    "reference": "home/scripts/check.sh",
                    "description": "Custom read-only check",
                    "category": "host-check",
                    "risk_level": "low",
                    "requires_human": False,
                    "auto_execute": True,
                    "read_only": True,
                    "deduplicate": False,
                    "timeout_seconds": 5,
                    "schema": {
                        "type": "object",
                        "properties": {
                            "mode": {"type": "string", "enum": ["fast", "full"]},
                            "verbose": {"type": "boolean"},
                            "count": {"type": "integer", "minimum": 1, "maximum": 10},
                            "strict": {"type": "boolean"},
                        },
                        "required": ["mode"],
                        "additionalProperties": False,
                    },
                    "argv": [
                        {"param": "mode", "flag": "--mode"},
                        {"param": "verbose", "flag": "--verbose"},
                        {"param": "count", "flag": "--count"},
                        {"when": "strict", "flag": "--strict"},
                    ],
                }
            ],
        },
    )
    settings = make_settings(
        tmp_path,
        repository_root=str(repo),
        script_manifest=str(manifest),
    )
    registry = build_default_registry(settings)
    metadata = next(item for item in registry.describe() if item["name"] == "check.custom")
    assert metadata["read_only"] is True
    assert metadata["deduplicate"] is False
    assert metadata["auto_execute"] is True
    wrapper = ActionWrapper(
        registry,
        settings=settings,
        idempotency_store=ActionIdempotencyStore(settings.action_state_db_path),
    )
    output, code = wrapper.execute(
        payload(
            "check.custom",
            {"mode": "full", "verbose": True, "count": 2, "strict": True},
        )
    )
    assert code == EXIT_OK, output
    assert output["result"]["stdout_summary"].strip() == "checked"
    assert marker.read_text(encoding="utf-8").splitlines() == [
        "--mode",
        "full",
        "--verbose",
        "--count",
        "2",
        "--strict",
    ]
    invalid, invalid_code = wrapper.execute(
        payload("check.custom", {"mode": "full", "extra": "nope"})
    )
    assert invalid_code == EXIT_VALIDATION
    assert invalid["error"]["code"] == "VALIDATION_ERROR"
    missing_required, missing_code = wrapper.execute(payload("check.custom", {}))
    assert missing_code == EXIT_VALIDATION
    assert missing_required["error"]["code"] == "VALIDATION_ERROR"


def test_manifest_validation_errors(tmp_path, monkeypatch):
    script = tmp_path / "demo.sh"
    script.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    sha = file_sha256(script)
    invalid_docs = [
        {
            "schema_version": 2,
            "scripts": [],
        },
        {
            "schema_version": 1,
            "scripts": [
                {"action": "notify.send", "script": "demo.sh"},
                {"action": "notify.send", "script": "demo.sh"},
            ],
        },
        {
            "schema_version": 1,
            "scripts": [{"action": "notify.send", "script": "${AIOPS_UNSET_TEST_VAR}"}],
        },
        {
            "schema_version": 1,
            "scripts": [{"action": "notify.send", "script": "demo.sh", "sha256": "abc"}],
        },
    ]
    for index, document in enumerate(invalid_docs):
        path = write_manifest(tmp_path / f"bad-{index}.yaml", document)
        with pytest.raises(ScriptManifestError):
            load_script_manifest(path)

    monkeypatch.setenv("AIOPS_TEST_SCRIPT_ROOT", str(tmp_path))
    valid = write_manifest(
        tmp_path / "valid.yaml",
        {
            "schema_version": 1,
            "scripts": [
                {
                    "action": "notify.send",
                    "script": "${AIOPS_TEST_SCRIPT_ROOT}/demo.sh",
                    "sha256": sha.upper(),
                }
            ],
        },
    )
    loaded = load_script_manifest(valid)
    assert loaded["notify.send"].script_path == script.resolve()
    assert loaded["notify.send"].sha256 == sha
    assert loaded["notify.send"].reference == "demo.sh"

    custom_without_argv = write_manifest(
        tmp_path / "custom-missing.yaml",
        {
            "schema_version": 1,
            "scripts": [
                {
                    "action": "check.noargv",
                    "script": "demo.sh",
                    "schema": {"type": "object", "properties": {}},
                }
            ],
        },
    )
    settings = make_settings(
        tmp_path,
        repository_root=str(tmp_path),
        script_manifest=str(custom_without_argv),
    )
    with pytest.raises(ScriptManifestError):
        build_default_registry(settings)


def test_inventory_verification_duplicates_and_negative_controls(tmp_path, capsys):
    root_a = tmp_path / "root-a"
    root_b = tmp_path / "root-b"
    (root_a / ".git").mkdir(parents=True)
    (root_a / "tests").mkdir()
    (root_a / "sub").mkdir()
    root_b.mkdir()
    managed = root_a / "ops.sh"
    managed.write_text("#!/usr/bin/env bash\necho ok\n", encoding="utf-8")
    duplicate = root_b / "copy.sh"
    duplicate.write_text(managed.read_text(encoding="utf-8"), encoding="utf-8")
    unique = root_a / "sub" / "unique.py"
    unique.write_text("print('unique')\n", encoding="utf-8")
    (root_a / ".git" / "hidden.sh").write_text("#!/bin/bash\nexit 0\n", encoding="utf-8")
    (root_a / "tests" / "test.sh").write_text("#!/bin/bash\nexit 0\n", encoding="utf-8")
    deep = root_a / "sub" / "deep" / "deeper" / "too_deep.sh"
    deep.parent.mkdir(parents=True)
    deep.write_text("#!/bin/bash\nexit 0\n", encoding="utf-8")

    manifest = write_manifest(
        tmp_path / "manifest.yaml",
        {
            "schema_version": 1,
            "scripts": [
                {
                    "action": "notify.send",
                    "script": str(managed),
                    "sha256": file_sha256(managed),
                    "reference": "root-a/ops.sh",
                    "source": "test",
                }
            ],
        },
    )
    output_file = tmp_path / "inventory.json"
    exit_code = inventory_main(
        [
            "--manifest",
            str(manifest),
            "--root",
            str(root_a),
            "--root",
            str(root_b),
            "--max-depth",
            "2",
            "--output",
            str(output_file),
        ]
    )
    assert exit_code == 0
    inventory = json.loads(capsys.readouterr().out)
    assert inventory["ok"] is True
    counts = inventory["counts"]
    assert counts["scanned"] == 3
    assert counts["managed"] == 1
    assert counts["duplicate"] == 1
    assert counts["unmanaged"] == 1
    assert counts["duplicate_groups"] == 1
    assert counts["manifest_ok"] == 1
    assert inventory["manifest_scripts"][0]["status"] == "ok"
    assert inventory["duplicate_groups"][0]["paths"] == sorted(
        [str(managed.resolve()), str(duplicate.resolve())]
    )
    scanned_paths = {item["path"] for item in inventory["scripts"]}
    assert str(deep.resolve()) not in scanned_paths
    assert str((root_a / ".git" / "hidden.sh").resolve()) not in scanned_paths
    assert str((root_a / "tests" / "test.sh").resolve()) not in scanned_paths
    assert json.loads(output_file.read_text(encoding="utf-8")) == inventory

    managed.write_text("#!/usr/bin/env bash\necho drifted\n", encoding="utf-8")
    assert (
        inventory_main(["--manifest", str(manifest), "--root", str(root_a)]) == 1
    )
    drift = json.loads(capsys.readouterr().out)
    assert drift["manifest_scripts"][0]["status"] == "drift"
    assert drift["counts"]["manifest_drift"] == 1
    drift_script = next(
        item for item in drift["scripts"] if item["path"] == str(managed.resolve())
    )
    assert drift_script["status"] == "managed_drift"

    managed.unlink()
    assert (
        inventory_main(["--manifest", str(manifest), "--root", str(root_a)]) == 1
    )
    missing = json.loads(capsys.readouterr().out)
    assert missing["manifest_scripts"][0]["status"] == "missing"
    assert missing["counts"]["manifest_missing"] == 1

    assert inventory_main([]) == 2
    assert "at least one --root" in capsys.readouterr().err

    assert inventory_main(["--manifest", str(manifest), "--root", str(tmp_path / "missing")]) == 2
    error_output = json.loads(capsys.readouterr().out)
    assert error_output["ok"] is False
    assert "does not exist" in error_output["error"]


def test_inventory_policy_excludes_classified_noise_and_rejects_invalid(tmp_path, capsys):
    root = tmp_path / "root"
    root.mkdir()
    managed = root / "ops.sh"
    managed.write_text("#!/usr/bin/env bash\necho managed\n", encoding="utf-8")
    noise = root / "noise.sh"
    noise.write_text("#!/usr/bin/env bash\necho third-party wrapper\n", encoding="utf-8")
    remaining = root / "remaining.py"
    remaining.write_text("print('unclassified')\n", encoding="utf-8")
    manifest = write_manifest(
        tmp_path / "manifest.yaml",
        {
            "schema_version": 1,
            "scripts": [
                {
                    "action": "notify.send",
                    "script": str(managed),
                    "sha256": file_sha256(managed),
                    "reference": "root/ops.sh",
                }
            ],
        },
    )
    policy = write_manifest(
        tmp_path / "policy.yaml",
        {
            "schema_version": 1,
            "exclude": [
                {
                    "pattern": str(noise),
                    "category": "third_party_tools",
                    "reason": "vendor wrapper, not an internal operational script",
                }
            ],
        },
    )
    exit_code = inventory_main(
        [
            "--manifest",
            str(manifest),
            "--policy",
            str(policy),
            "--root",
            str(root),
        ]
    )
    assert exit_code == 0
    inventory = json.loads(capsys.readouterr().out)
    assert inventory["ok"] is True
    assert inventory["policy"] == str(policy.resolve())
    assert inventory["policy_rule_count"] == 1
    assert inventory["counts"]["scanned"] == 3
    assert inventory["counts"]["managed"] == 1
    assert inventory["counts"]["ignored"] == 1
    assert inventory["counts"]["unmanaged"] == 1
    assert inventory["policy_categories"] == {"third_party_tools": 1}
    noise_item = next(item for item in inventory["scripts"] if item["path"] == str(noise.resolve()))
    assert noise_item["status"] == "ignored"
    assert noise_item["policy_category"] == "third_party_tools"
    assert noise_item["policy_reason"] == "vendor wrapper, not an internal operational script"
    remaining_item = next(
        item for item in inventory["scripts"] if item["path"] == str(remaining.resolve())
    )
    assert remaining_item["status"] == "unmanaged"

    invalid_policy = write_manifest(
        tmp_path / "bad-policy.yaml",
        {"schema_version": 2, "exclude": []},
    )
    assert (
        inventory_main(
            ["--manifest", str(manifest), "--policy", str(invalid_policy), "--root", str(root)]
        )
        == 2
    )
    error_output = json.loads(capsys.readouterr().out)
    assert error_output["ok"] is False
    assert "schema_version must be 1" in error_output["error"]
