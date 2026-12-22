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
    build_audit_incidents,
    build_machine_report,
    emit_machine_incidents,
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
            "snapshot_id": 7,
            "inventory_changes": {
                "available": True,
                "first_report": False,
                "changed": False,
                "summary": {"changed": False},
            },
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
    assert result["upload"]["snapshot_id"] == 7
    assert result["upload"]["inventory_changes"]["changed"] is False
    assert calls[0]["api_url"] == "http://api.test"
    assert calls[0]["token"] == "synthetic-secret-value"
    assert calls[0]["timeout"] == 15.0
    assert calls[0]["report"]["machine_id"] == "test-host"


def test_build_audit_incidents_is_stable_and_groups_security_copies():
    report = {
        "machine_id": "test-host",
        "generated_at": "2026-12-22T11:50:00Z",
        "runtime_bindings": {
            "uncovered_references": [
                {
                    "source_type": "systemd",
                    "unit": "/etc/systemd/system/gap.service",
                    "directive": "ExecStart",
                    "script_path_candidate": "/home/ops/missing.sh",
                    "inventory_classification": "missing_path",
                },
                {
                    "source_type": "cron",
                    "file": "/etc/cron.d/jobs",
                    "script_path_candidate": "/home/ops/drift.sh",
                    "inventory_classification": "managed_drift",
                },
            ]
        },
        "manifest_scripts": [
            {
                "action": "test.read",
                "path": "/home/ops/managed.sh",
                "reference": "scripts/managed.sh",
                "status": "drift",
                "expected_sha256": "0" * 64,
                "actual_sha256": "1" * 64,
            },
            {"action": "test.ok", "path": "/home/ops/ok.sh", "status": "ok"},
        ],
        "scripts": [
            {
                "path": "/home/ops/secret-a.py",
                "status": "ignored",
                "policy_category": "security_blocked",
                "policy_reason": "hardcoded credential; do not onboard",
                "sha256": "a" * 64,
            },
            {
                "path": "/home/ops/secret-b.py",
                "status": "ignored",
                "policy_category": "security_blocked",
                "policy_reason": "hardcoded credential; do not onboard",
                "sha256": "a" * 64,
            },
            {
                "path": "/home/ops/ddns.sh",
                "status": "ignored",
                "policy_category": "security_blocked",
                "policy_reason": "hardcoded credential; do not onboard",
                "sha256": "b" * 64,
            },
            {
                "path": "/home/ops/route.sh",
                "status": "ignored",
                "policy_category": "runtime_drift",
                "policy_reason": "installed copy differs",
                "sha256": "c" * 64,
            },
            {
                "path": "/home/ops/vendor.sh",
                "status": "ignored",
                "policy_category": "third_party_tools",
                "policy_reason": "vendor",
                "sha256": "d" * 64,
            },
        ],
        "secret_scan": {
            "schema_version": 1,
            "generated_at": "2026-12-22T11:50:00Z",
            "scanned_files": 2,
            "findings_count": 3,
            "findings": [
                {
                    "path": "/home/ops/secret-a.py",
                    "line": 10,
                    "kind": "sensitive_assignment",
                    "key": "secret",
                    "severity": "high",
                    "fingerprint": "secret-scan-" + "1" * 24,
                },
                {
                    "path": "/home/ops/other.sh",
                    "line": 4,
                    "kind": "sensitive_assignment",
                    "key": "password",
                    "severity": "high",
                    "fingerprint": "secret-scan-" + "2" * 24,
                },
                {
                    "path": "/home/ops/other.sh",
                    "line": 8,
                    "kind": "known_token_prefix",
                    "key": "token_prefix",
                    "severity": "high",
                    "fingerprint": "secret-scan-" + "3" * 24,
                },
            ],
            "unreadable": [],
            "counts_by_severity": {"high": 3},
            "counts_by_kind": {
                "known_token_prefix": 1,
                "sensitive_assignment": 2,
            },
            "ok": False,
        },
    }
    incidents = build_audit_incidents(report)
    assert len(incidents) == 7
    by_name: dict[str, list[dict]] = {}
    for incident in incidents:
        assert incident["source"] == "script-audit"
        assert incident["service"] == "script-management"
        assert incident["target"] == "test-host"
        assert incident["machine_id"] == "test-host"
        assert incident["fingerprint"].startswith("script-audit-")
        assert len(incident["fingerprint"]) == len("script-audit-") + 32
        assert incident["alert"]["machine_id"] == "test-host"
        by_name.setdefault(incident["alert"]["alert_name"], []).append(incident)

    runtime = by_name["ScriptRuntimeReferenceUncovered"]
    assert {item["alert"]["classification"] for item in runtime} == {
        "missing_path",
        "managed_drift",
    }
    assert {item["severity"] for item in runtime} == {"medium", "high"}
    manifest = by_name["ScriptManifestIntegrityFailure"]
    assert len(manifest) == 1
    assert manifest[0]["severity"] == "high"
    security = by_name["ScriptSecurityBlocked"]
    assert len(security) == 2
    assert {item["severity"] for item in security} == {"high"}
    grouped = next(
        item for item in security if item["alert"]["sha256"] == "a" * 64
    )
    assert grouped["alert"]["paths"] == [
        "/home/ops/secret-a.py",
        "/home/ops/secret-b.py",
    ]
    drift = by_name["ScriptRuntimeDrift"]
    assert len(drift) == 1
    assert drift[0]["severity"] == "medium"
    secret = by_name["ScriptSecretFinding"]
    assert len(secret) == 1
    assert secret[0]["severity"] == "high"
    assert secret[0]["alert"]["path"] == "/home/ops/other.sh"
    assert len(secret[0]["alert"]["findings"]) == 2
    assert {
        item["key"] for item in secret[0]["alert"]["findings"]
    } == {"password", "token_prefix"}
    assert all(
        item["alert"].get("path") != "/home/ops/secret-a.py" for item in incidents
    )
    assert len({item["fingerprint"] for item in incidents}) == len(incidents)
    assert [item["fingerprint"] for item in build_audit_incidents(report)] == [
        item["fingerprint"] for item in incidents
    ]
    # Vendor-policy scripts are not emitted; no raw secret value is present.
    assert all(
        item["alert"].get("path") != "/home/ops/vendor.sh"
        and "/home/ops/vendor.sh" not in item["alert"].get("paths", [])
        for item in incidents
    )
    assert all("d" * 64 not in json.dumps(item) for item in incidents)


def test_emit_machine_incidents_create_dedup_and_error_paths():
    incidents = [
        {
            "source": "script-audit",
            "service": "script-management",
            "target": "test-host",
            "machine_id": "test-host",
            "severity": "medium",
            "fingerprint": "script-audit-" + "a" * 32,
            "alert": {"alert_name": "First"},
        },
        {
            "source": "script-audit",
            "service": "script-management",
            "target": "test-host",
            "machine_id": "test-host",
            "severity": "high",
            "fingerprint": "script-audit-" + "b" * 32,
            "alert": {"alert_name": "Second"},
        },
    ]
    seen: list[dict] = []
    responses = iter(
        [
            httpx.Response(
                201,
                json={
                    "incident_id": "INC-2026-A",
                    "fingerprint": incidents[0]["fingerprint"],
                    "status": "RECEIVED",
                    "severity": "medium",
                    "duplicate": False,
                },
            ),
            httpx.Response(
                200,
                json={
                    "incident_id": "INC-2026-B",
                    "fingerprint": incidents[1]["fingerprint"],
                    "status": "RECEIVED",
                    "severity": "high",
                    "duplicate": True,
                },
            ),
        ]
    )

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(
            {
                "url": str(request.url),
                "authorization": request.headers.get("Authorization"),
                "body": json.loads(request.content.decode("utf-8")),
            }
        )
        return next(responses)

    result = emit_machine_incidents(
        incidents,
        api_url="http://api.test/",
        token="synthetic-token",
        transport=httpx.MockTransport(handler),
    )
    assert result["total"] == 2
    assert result["created"] == 1
    assert result["deduplicated"] == 1
    assert [item["incident_id"] for item in result["items"]] == [
        "INC-2026-A",
        "INC-2026-B",
    ]
    assert all(
        item["url"] == "http://api.test/api/v1/incidents"
        and item["authorization"] == "Bearer synthetic-token"
        for item in seen
    )
    assert [item["body"] for item in seen] == incidents

    def no_requests(request: httpx.Request) -> httpx.Response:
        raise AssertionError("empty incident list must not call the API")

    empty = emit_machine_incidents(
        [],
        api_url="http://api.test",
        token="token",
        transport=httpx.MockTransport(no_requests),
    )
    assert empty == {"total": 0, "created": 0, "deduplicated": 0, "items": []}

    def reject(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            401,
            json={"code": "UNAUTHENTICATED", "message": "Missing or invalid API token"},
        )

    with pytest.raises(UploadError) as exc_info:
        emit_machine_incidents(
            incidents[:1],
            api_url="http://api.test",
            token="bad-token",
            transport=httpx.MockTransport(reject),
        )
    assert exc_info.value.code == "UNAUTHENTICATED"
    assert exc_info.value.status_code == 401
    assert "bad-token" not in exc_info.value.message

    def broken(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection failed", request=request)

    with pytest.raises(MachineReportError, match="incident request failed"):
        emit_machine_incidents(
            incidents[:1],
            api_url="http://api.test",
            token="token",
            transport=httpx.MockTransport(broken),
        )


def test_machine_report_cli_emit_incidents_paths(tmp_path, monkeypatch, capsys):
    scripts, manifest, unit_dir, cron_dir = setup_workspace(tmp_path)
    base_args = [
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
        "--api-url",
        "http://api.test",
        "--api-token-env",
        "TEST_AIOPS_TOKEN",
    ]
    monkeypatch.setenv("TEST_AIOPS_TOKEN", "synthetic-secret-value")
    missing_upload = main(base_args + ["--emit-incidents"])
    assert missing_upload == EXIT_USAGE
    assert "requires --upload" in json.loads(capsys.readouterr().out)["error"]

    calls: list[dict] = []

    def fake_upload(report, *, api_url, token, timeout):
        calls.append({"kind": "upload", "report": report, "token": token})
        return {
            "inventory_summary": {"ok": True, "runtime_ok": True},
            "latest_inventory": {"ok": True, "runtime_ok": True},
            "snapshot_id": 8,
            "inventory_changes": {"available": True, "changed": False},
        }

    def fake_emit(incidents, *, api_url, token, timeout):
        calls.append({"kind": "emit", "incidents": incidents, "token": token})
        return {
            "total": len(incidents),
            "created": len(incidents),
            "deduplicated": 0,
            "items": [
                {
                    "incident_id": "INC-2026-EMIT",
                    "fingerprint": item["fingerprint"],
                    "created": True,
                    "deduplicated": False,
                }
                for item in incidents
            ],
        }

    monkeypatch.setattr(machine_report, "upload_machine_report", fake_upload)
    monkeypatch.setattr(machine_report, "emit_machine_incidents", fake_emit)

    hidden = scripts / "unmanaged.sh"
    hidden.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    (unit_dir / "hidden.service").write_text(
        f"[Service]\nExecStart=/bin/bash {hidden}\n",
        encoding="utf-8",
    )
    code = main(base_args + ["--upload", "--emit-incidents"])
    assert code == EXIT_ISSUES  # report has one uncovered runtime reference
    stdout = capsys.readouterr().out
    assert "synthetic-secret-value" not in stdout
    result = json.loads(stdout)
    assert result["uploaded"] is True
    assert result["upload"]["snapshot_id"] == 8
    assert result["incidents"]["created"] == 1
    assert result["incidents"]["items"][0]["incident_id"] == "INC-2026-EMIT"
    assert [call["kind"] for call in calls] == ["upload", "emit"]
    assert calls[1]["incidents"][0]["alert"]["kind"] == "runtime_binding_uncovered"
    assert calls[1]["incidents"][0]["severity"] == "medium"

    def fake_emit_error(incidents, *, api_url, token, timeout):
        raise UploadError("UNAUTHENTICATED", "Missing or invalid API token", 401)

    monkeypatch.setattr(machine_report, "emit_machine_incidents", fake_emit_error)
    code_error = main(base_args + ["--upload", "--emit-incidents"])
    assert code_error == EXIT_ISSUES
    error_stdout = capsys.readouterr().out
    assert "synthetic-secret-value" not in error_stdout
    error_result = json.loads(error_stdout)
    assert error_result["uploaded"] is True
    assert error_result["incidents_uploaded"] is False
    assert error_result["error"]["code"] == "UNAUTHENTICATED"


def test_machine_report_secret_scan_flag_reports_masked_findings(tmp_path, capsys):
    scripts, manifest, unit_dir, cron_dir = setup_workspace(tmp_path)
    synthetic = "synthetic-inline-" + "credential-123456"
    leaky = scripts / "leaky.py"
    leaky.write_text(
        'password = "' + synthetic + '"\n',
        encoding="utf-8",
    )
    report = build_machine_report(
        machine_id="secret-host",
        roots=[scripts],
        manifest_path=manifest,
        unit_dirs=[unit_dir],
        cron_dirs=[cron_dir],
        secret_scan=True,
    )
    assert report["secret_ok"] is False
    assert report["ok"] is False
    scan = report["secret_scan"]
    assert scan["findings_count"] == 1
    assert scan["findings"][0]["path"] == str(leaky.resolve())
    assert scan["findings"][0]["key"] == "password"
    assert synthetic not in json.dumps(report, ensure_ascii=False)

    code = main(
        [
            "--machine-id",
            "secret-host",
            "--manifest",
            str(manifest),
            "--root",
            str(scripts),
            "--unit-dir",
            str(unit_dir),
            "--cron-dir",
            str(cron_dir),
            "--secret-scan",
        ]
    )
    assert code == EXIT_ISSUES
    stdout = capsys.readouterr().out
    assert synthetic not in stdout
    parsed = json.loads(stdout)
    assert parsed["secret_ok"] is False
    assert parsed["secret_scan"]["findings_count"] == 1
    assert any(
        item["alert"]["alert_name"] == "ScriptSecretFinding"
        for item in build_audit_incidents(parsed)
    )
