from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from aiops import script_inventory as inventory_module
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
from aiops.runtime_binding import main as runtime_audit_main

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


def test_explicit_policy_disposition_overrides_duplicate_copy_classification(tmp_path, capsys):
    root = tmp_path / "root"
    root.mkdir()
    secret_original = root / "secret-original.py"
    secret_original.write_text("print('contains reviewed hardcoded secret')\n", encoding="utf-8")
    secret_copy = root / "secret-copy.py"
    secret_copy.write_text(
        "print('contains reviewed hardcoded secret')\n", encoding="utf-8"
    )
    benign_a = root / "benign-a.sh"
    benign_a.write_text("#!/usr/bin/env bash\necho benign\n", encoding="utf-8")
    benign_b = root / "benign-b.sh"
    benign_b.write_text("#!/usr/bin/env bash\necho benign\n", encoding="utf-8")
    policy = write_manifest(
        tmp_path / "policy-security.yaml",
        {
            "schema_version": 1,
            "exclude": [
                {
                    "pattern": str(secret_copy),
                    "category": "security_blocked",
                    "reason": "hardcoded credential; duplicate copy must not be onboarded",
                },
                {
                    "pattern": str(benign_b),
                    "category": "dev_tooling",
                    "reason": "explicitly reviewed non-operational helper",
                },
            ],
        },
    )
    exit_code = inventory_main(
        ["--policy", str(policy), "--root", str(root)]
    )
    assert exit_code == 0
    inventory = json.loads(capsys.readouterr().out)
    assert inventory["ok"] is True
    by_path = {item["path"]: item for item in inventory["scripts"]}
    assert by_path[str(secret_copy.resolve())]["status"] == "ignored"
    assert by_path[str(secret_copy.resolve())]["policy_category"] == "security_blocked"
    assert "hardcoded credential" in by_path[str(secret_copy.resolve())]["policy_reason"]
    assert by_path[str(secret_original.resolve())]["status"] == "duplicate"
    assert by_path[str(benign_a.resolve())]["status"] == "duplicate"
    assert by_path[str(benign_b.resolve())]["status"] == "ignored"
    assert by_path[str(benign_b.resolve())]["policy_category"] == "dev_tooling"
    assert inventory["counts"]["ignored"] == 2
    assert inventory["counts"]["duplicate"] == 2
    assert inventory["policy_categories"] == {
        "dev_tooling": 1,
        "security_blocked": 1,
    }


def test_unreadable_scripts_can_match_policy_dispositions(tmp_path, capsys, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    protected = root / "protected.py"
    protected.write_text("print('unreadable to current user')\n", encoding="utf-8")
    readable = root / "readable.sh"
    readable.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    real_sha = inventory_module.file_sha256

    def fake_sha(path: Path) -> str:
        if Path(path).name == "protected.py":
            raise PermissionError("permission denied")
        return real_sha(path)

    monkeypatch.setattr(inventory_module, "file_sha256", fake_sha)
    policy = write_manifest(
        tmp_path / "policy.yaml",
        {
            "schema_version": 1,
            "exclude": [
                {
                    "pattern": str(protected),
                    "category": "root_owned_dependency",
                    "reason": "root-owned dependency; unreadable to platform user",
                }
            ],
        },
    )
    assert inventory_main(["--policy", str(policy), "--root", str(root)]) == 0
    inventory = json.loads(capsys.readouterr().out)
    assert inventory["counts"]["unreadable"] == 1
    assert inventory["counts"]["managed"] == 0
    assert inventory["unreadable_policy_categories"] == {
        "root_owned_dependency": 1
    }
    assert inventory["unreadable"] == [
        {
            "path": str(protected.resolve()),
            "error": "PermissionError",
            "policy_category": "root_owned_dependency",
            "policy_reason": "root-owned dependency; unreadable to platform user",
        }
    ]


def test_duplicate_groups_annotate_reviewed_and_unreviewed_paths(tmp_path, capsys):
    root = tmp_path / "root"
    root.mkdir()
    first = root / "first.sh"
    second = root / "second.sh"
    content = "#!/usr/bin/env bash\necho duplicate\n"
    first.write_text(content, encoding="utf-8")
    second.write_text(content, encoding="utf-8")
    policy = write_manifest(
        tmp_path / "policy.yaml",
        {
            "schema_version": 1,
            "exclude": [
                {
                    "pattern": str(first),
                    "category": "duplicate_copy",
                    "reason": "reviewed copy",
                },
                {
                    "pattern": str(second),
                    "category": "duplicate_copy",
                    "reason": "reviewed copy",
                },
            ],
        },
    )
    assert inventory_main(["--policy", str(policy), "--root", str(root)]) == 0
    inventory = json.loads(capsys.readouterr().out)
    assert inventory["counts"]["duplicate"] == 0
    assert inventory["counts"]["ignored"] == 2
    assert inventory["counts"]["duplicate_groups"] == 1
    assert inventory["counts"]["unreviewed_duplicate_groups"] == 0
    group = inventory["duplicate_groups"][0]
    assert group["paths"] == sorted([str(first.resolve()), str(second.resolve())])
    assert group["managed_paths"] == []
    assert group["unreviewed_paths"] == []
    assert len(group["dispositioned_paths"]) == 2
    assert all(
        item["policy_category"] == "duplicate_copy"
        for item in group["dispositioned_paths"]
    )


def test_runtime_binding_audit_detects_uncovered_and_classifies_references(tmp_path, capsys):
    scripts_dir = tmp_path / "scripts"
    scripts_dir.mkdir()
    managed = scripts_dir / "managed.sh"
    managed.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    ignored = scripts_dir / "ignored.py"
    ignored.write_text("print('ignored')\n", encoding="utf-8")
    hidden = scripts_dir / "not-scanned.sh"
    hidden.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    unit_dir = tmp_path / "systemd"
    unit_dir.mkdir()
    (unit_dir / "managed.service").write_text(
        f"[Service]\nExecStart=/bin/bash {managed}\n", encoding="utf-8"
    )
    (unit_dir / "ignored.service").write_text(
        f"[Service]\nExecStart=/usr/bin/python3 {ignored}\n", encoding="utf-8"
    )
    (unit_dir / "hidden.service").write_text(
        f"[Service]\nExecStart=/bin/bash {hidden}\n", encoding="utf-8"
    )
    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir()
    (cron_dir / "jobs").write_text(
        f"0 5 * * * root /bin/bash {managed} --flag\n", encoding="utf-8"
    )
    external_tool = tmp_path / "external-tool"
    external_tool.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    os.chmod(external_tool, 0o755)
    external_link = scripts_dir / "external-tool"
    external_link.symlink_to(external_tool)
    (unit_dir / "external.service").write_text(
        f"[Service]\nExecStart={external_link}\n", encoding="utf-8"
    )
    inventory = tmp_path / "inventory.json"
    inventory.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "scripts": [
                    {"path": str(managed.resolve()), "status": "managed"},
                    {"path": str(ignored.resolve()), "status": "ignored"},
                ],
            }
        ),
        encoding="utf-8",
    )
    exit_code = runtime_audit_main(
        [
            "--inventory",
            str(inventory),
            "--unit-dir",
            str(unit_dir),
            "--cron-dir",
            str(cron_dir),
        ]
    )
    assert exit_code == 1
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] is False
    assert report["references_count"] == 5
    assert report["classification_counts"]["managed"] == 2
    assert report["classification_counts"]["policy_ignored"] == 1
    assert report["classification_counts"]["script_not_in_inventory"] == 1
    assert report["classification_counts"]["symlink_other"] == 1
    assert len(report["uncovered_references"]) == 2
    uncovered_paths = {item["script_path_candidate"] for item in report["uncovered_references"]}
    assert str(hidden) in uncovered_paths
    assert str(external_link) in uncovered_paths

    # uv-tool symlink target and obvious binaries are classified without failing the audit
    uv_tools = tmp_path / ".local/share/uv/tools"
    uv_tools.mkdir(parents=True)
    uv_target = uv_tools / "tool-script"
    uv_target.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    os.chmod(uv_target, 0o755)
    uv_link = scripts_dir / "uv-tool"
    uv_link.symlink_to(uv_target)
    (unit_dir / "uv.service").write_text(
        f"[Service]\nExecStart={uv_link}\n", encoding="utf-8"
    )
    (unit_dir / "hidden.service").unlink()
    (unit_dir / "external.service").unlink()
    binary = tmp_path / "binary-tool"
    binary.write_bytes(b"\x7fELF")
    os.chmod(binary, 0o755)
    (unit_dir / "binary.service").write_text(
        f"[Service]\nExecStart={binary}\n", encoding="utf-8"
    )
    binary_link = scripts_dir / "binary-link"
    binary_link.symlink_to(binary)
    (unit_dir / "binary-link.service").write_text(
        f"[Service]\nExecStart={binary_link}\n", encoding="utf-8"
    )
    exit_code = runtime_audit_main(
        [
            "--inventory",
            str(inventory),
            "--unit-dir",
            str(unit_dir),
            "--cron-dir",
            str(cron_dir),
        ]
    )
    assert exit_code == 0
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] is True
    assert report["classification_counts"]["symlink_external_tool"] == 2
    assert report["classification_counts"]["binary_or_non_script"] == 1
    assert report["uncovered_references"] == []

    assert runtime_audit_main([]) == 2
    assert "inventory" in capsys.readouterr().err
