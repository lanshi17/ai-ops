from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import httpx
import pytest

from aiops import machine_report
from aiops.machine_config import MachineConfigError
from aiops.machine_report import (
    EXIT_ISSUES,
    EXIT_OK,
    EXIT_USAGE,
    MachineReportError,
    UploadError,
    build_machine_report,
    main,
    upload_machine_report,
)


def test_machine_report_imports_without_circular_dependency():
    completed = subprocess.run(
        [
            sys.executable,
            "-c",
            "import aiops.machine_report; import aiops.action_wrapper; print('ok')",
        ],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip() == "ok"


def setup_workspace(tmp_path: Path, *, digest: str | None = None):
    scripts = tmp_path / "scripts"
    scripts.mkdir(parents=True)
    managed = scripts / "managed.sh"
    content = "#!/usr/bin/env bash\nprintf 'managed\\n'\n"
    managed.write_text(content, encoding="utf-8")
    actual_digest = hashlib.sha256(content.encode()).hexdigest()
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "scripts": [
                    {
                        "action": "test.read",
                        "script": str(managed),
                        "sha256": digest or actual_digest,
                        "reference": "scripts/managed.sh",
                        "source": "test",
                        "category": "test",
                        "risk_level": "low",
                        "requires_human": False,
                        "auto_execute": False,
                        "read_only": True,
                        "deduplicate": False,
                        "schema": {
                            "type": "object",
                            "properties": {},
                            "required": [],
                            "additionalProperties": False,
                        },
                        "argv": [],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    unit_dir = tmp_path / "systemd"
    unit_dir.mkdir()
    (unit_dir / "managed.service").write_text(
        f"[Service]\nExecStart=/bin/bash {managed}\n",
        encoding="utf-8",
    )
    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir()
    return scripts, manifest, unit_dir, cron_dir


def test_machine_report_cli_builds_and_resolves_registry_manifest(tmp_path, capsys):
    scripts, manifest, unit_dir, cron_dir = setup_workspace(tmp_path)
    output = tmp_path / "report.json"
    code = main(
        [
            "--machine-id",
            "test-host",
            "--manifest",
            str(manifest),
            "--root",
            str(scripts),
            "--unit-dir",
            str(unit_dir),
            "--cron-dir",
            str(cron_dir),
            "--output",
            str(output),
        ]
    )
    assert code == EXIT_OK
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] is True
    assert report["machine_id"] == "test-host"
    assert report["inventory_ok"] is True
    assert report["runtime_ok"] is True
    assert report["counts"]["managed"] == 1
    assert report["runtime_bindings"]["references_count"] == 1
    assert report["runtime_bindings"]["uncovered_references"] == []
    assert report["runtime_bindings"]["inventory"] == "machine:test-host"
    assert json.loads(output.read_text(encoding="utf-8")) == report

    registry = tmp_path / "machines.yaml"
    registry.write_text(
        "schema_version: 1\nmachines:\n"
        "  - machine_id: test-host\n"
        "    name: test-host\n"
        "    address: localhost\n"
        "    transport: local\n"
        f"    manifest: {manifest}\n",
        encoding="utf-8",
    )
    resolved = build_machine_report(
        machine_id="test-host",
        roots=[scripts],
        machine_registry_path=registry,
        unit_dirs=[unit_dir],
        cron_dirs=[cron_dir],
    )
    assert resolved["ok"] is True
    assert resolved["manifest"] == str(manifest.resolve())


def test_machine_report_flags_unmanaged_reference_and_manifest_drift(tmp_path, capsys):
    scripts, manifest, unit_dir, cron_dir = setup_workspace(tmp_path)
    hidden = scripts / "unmanaged.sh"
    hidden.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    (unit_dir / "hidden.service").write_text(
        f"[Service]\nExecStart=/bin/bash {hidden}\n",
        encoding="utf-8",
    )
    code = main(
        [
            "--machine-id",
            "test-host",
            "--manifest",
            str(manifest),
            "--root",
            str(scripts),
            "--unit-dir",
            str(unit_dir),
            "--cron-dir",
            str(cron_dir),
        ]
    )
    assert code == EXIT_ISSUES
    report = json.loads(capsys.readouterr().out)
    assert report["inventory_ok"] is True
    assert report["runtime_ok"] is False
    assert report["ok"] is False
    uncovered = report["runtime_bindings"]["uncovered_references"]
    assert len(uncovered) == 1
    assert uncovered[0]["inventory_classification"] == "unmanaged"

    drift_scripts, drift_manifest, drift_unit, drift_cron = setup_workspace(
        tmp_path / "drift",
        digest="0" * 64,
    )
    bad = build_machine_report(
        machine_id="drift-host",
        roots=[drift_scripts],
        manifest_path=drift_manifest,
        unit_dirs=[drift_unit],
        cron_dirs=[drift_cron],
    )
    assert bad["inventory_ok"] is False
    assert bad["runtime_ok"] is False
    assert bad["ok"] is False
    assert bad["runtime_bindings"]["classification_counts"]["managed_drift"] == 1


def test_machine_report_validation_and_no_runtime_audit(tmp_path, capsys):
    scripts, manifest, unit_dir, cron_dir = setup_workspace(tmp_path)
    with pytest.raises(MachineReportError, match="machine_id"):
        build_machine_report(machine_id="Bad ID", roots=[scripts])
    with pytest.raises(MachineReportError, match="at least one root"):
        build_machine_report(machine_id="test-host", roots=[])

    registry = tmp_path / "machines.yaml"
    registry.write_text(
        "schema_version: 1\nmachines:\n"
        "  - machine_id: other-host\n"
        "    transport: local\n\n",
        encoding="utf-8",
    )
    with pytest.raises(MachineConfigError, match="machine not found"):
        build_machine_report(
            machine_id="test-host",
            roots=[scripts],
            machine_registry_path=registry,
        )

    code = main(
        [
            "--machine-id",
            "test-host",
            "--manifest",
            str(manifest),
            "--root",
            str(scripts),
            "--unit-dir",
            str(unit_dir),
            "--cron-dir",
            str(cron_dir),
            "--no-runtime-audit",
        ]
    )
    assert code == EXIT_OK
    report = json.loads(capsys.readouterr().out)
    assert report["runtime_bindings"] is None
    assert report["runtime_ok"] is None
    assert report["ok"] is True

    bad_id = main(["--machine-id", "Bad ID", "--root", str(scripts)])
    assert bad_id == EXIT_USAGE
    assert json.loads(capsys.readouterr().out)["error"]
    missing_root = main(["--machine-id", "test-host"])
    assert missing_root == EXIT_USAGE
    assert "root" in json.loads(capsys.readouterr().out)["error"]


def test_upload_machine_report_request_and_errors(tmp_path):
    scripts, manifest, unit_dir, cron_dir = setup_workspace(tmp_path)
    report = build_machine_report(
        machine_id="test-host",
        roots=[scripts],
        manifest_path=manifest,
        unit_dirs=[unit_dir],
        cron_dirs=[cron_dir],
    )
    seen: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(
            {
                "method": request.method,
                "url": str(request.url),
                "authorization": request.headers.get("Authorization"),
                "body": json.loads(request.content.decode("utf-8")),
            }
        )
        return httpx.Response(
            200,
            json={
                "inventory_summary": {"ok": True, "runtime_ok": True},
                "latest_inventory": {"ok": True, "runtime_ok": True},
            },
        )

    uploaded = upload_machine_report(
        report,
        api_url="http://api.test/",
        token="synthetic-token",
        transport=httpx.MockTransport(handler),
    )
    assert uploaded["inventory_summary"]["ok"] is True
    assert seen[0]["method"] == "POST"
    assert seen[0]["url"] == "http://api.test/api/v1/machines/test-host/inventory"
    assert seen[0]["authorization"] == "Bearer synthetic-token"
    assert seen[0]["body"] == report

    def reject(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            401,
            json={"code": "UNAUTHENTICATED", "message": "Missing or invalid API token"},
        )

    with pytest.raises(UploadError) as exc_info:
        upload_machine_report(
            report,
            api_url="http://api.test",
            token="bad-token",
            transport=httpx.MockTransport(reject),
        )
    assert exc_info.value.code == "UNAUTHENTICATED"
    assert exc_info.value.status_code == 401
    assert "bad-token" not in exc_info.value.message

    def broken(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection failed", request=request)

    with pytest.raises(MachineReportError, match="upload request failed"):
        upload_machine_report(
            report,
            api_url="http://api.test",
            token="token",
            transport=httpx.MockTransport(broken),
        )
    with pytest.raises(MachineReportError, match="token is empty"):
        upload_machine_report(report, api_url="http://api.test", token="")


def test_machine_report_cli_upload_paths(tmp_path, monkeypatch, capsys):
    scripts, manifest, unit_dir, cron_dir = setup_workspace(tmp_path)
    monkeypatch.delenv("TEST_AIOPS_TOKEN", raising=False)
    missing_token = main(
        [
            "--machine-id",
            "test-host",
            "--manifest",
            str(manifest),
            "--root",
            str(scripts),
            "--unit-dir",
            str(unit_dir),
            "--cron-dir",
            str(cron_dir),
            "--upload",
            "--api-url",
            "http://api.test",
            "--api-token-env",
            "TEST_AIOPS_TOKEN",
        ]
    )
    assert missing_token == EXIT_USAGE
    assert "TEST_AIOPS_TOKEN" in json.loads(capsys.readouterr().out)["error"]

    monkeypatch.setenv("TEST_AIOPS_TOKEN", "synthetic-secret-value")
    calls: list[dict] = []

    def fake_upload(report, *, api_url, token, timeout):
        calls.append(
            {
                "report": report,
                "api_url": api_url,
                "token": token,
                "timeout": timeout,
            }
        )
        return {
            "inventory_summary": {"ok": True, "runtime_ok": True},
            "latest_inventory": {"ok": True, "runtime_ok": True},
        }

    monkeypatch.setattr(machine_report, "upload_machine_report", fake_upload)
    code = main(
        [
            "--machine-id",
            "test-host",
            "--manifest",
            str(manifest),
            "--root",
            str(scripts),
            "--unit-dir",
            str(unit_dir),
            "--cron-dir",
            str(cron_dir),
            "--upload",
            "--api-url",
            "http://api.test",
            "--api-token-env",
            "TEST_AIOPS_TOKEN",
        ]
    )
    assert code == EXIT_OK
    stdout = capsys.readouterr().out
    assert "synthetic-secret-value" not in stdout
    result = json.loads(stdout)
    assert result["uploaded"] is True
    assert result["ok"] is True
    assert result["machine_id"] == "test-host"
    assert result["upload"]["inventory_summary"]["ok"] is True
    assert calls[0]["api_url"] == "http://api.test"
    assert calls[0]["token"] == "synthetic-secret-value"
    assert calls[0]["timeout"] == 15.0
    assert calls[0]["report"]["machine_id"] == "test-host"
