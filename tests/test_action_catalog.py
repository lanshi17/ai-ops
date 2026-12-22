from __future__ import annotations

import hashlib
import json

from aiops.machine_report import build_machine_report
from conftest import TEST_API_TOKEN


def _manifest_workspace(tmp_path):
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    script = scripts / "echo.sh"
    script.write_text("#!/usr/bin/env bash\necho catalog\n", encoding="utf-8")
    digest = hashlib.sha256(script.read_bytes()).hexdigest()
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
                        "source": "catalog-test",
                        "category": "test",
                        "description": "catalog metadata action",
                        "risk_level": "low",
                        "requires_human": False,
                        "auto_execute": True,
                        "read_only": True,
                        "deduplicate": False,
                        "timeout_seconds": 7,
                        "schema": {
                            "type": "object",
                            "properties": {"message": {"type": "string"}},
                            "required": [],
                            "additionalProperties": False,
                        },
                        "argv": [{"param": "message"}],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    return scripts, script, manifest


def test_machine_report_embeds_sanitized_action_catalog(tmp_path):
    scripts, script, manifest = _manifest_workspace(tmp_path)
    report = build_machine_report(
        machine_id="host-central",
        roots=[scripts],
        manifest_path=manifest,
        runtime_audit=False,
        secret_scan=False,
    )
    catalog = report["action_catalog"]
    assert report["action_catalog_error"] is None
    assert len(catalog) == 1
    action = catalog[0]
    assert action["name"] == "test.echo"
    assert action["machine_id"] == "host-central"
    assert action["manifest_reference"] == "scripts/echo.sh"
    assert action["risk_level"] == "low"
    assert action["requires_human"] is False
    assert action["auto_execute"] is True
    assert action["read_only"] is True
    assert action["deduplicate"] is False
    assert action["timeout_seconds"] == 7.0
    assert action["source_script"] == "scripts/echo.sh"
    assert action["schema"]["properties"]["message"]["type"] == "string"
    rendered = json.dumps(catalog)
    assert str(script.resolve()) not in rendered
    assert "argv" not in rendered and "script_path" not in rendered


def test_uploaded_action_catalog_serves_actions_without_local_manifest(client, tmp_path):
    scripts, script, manifest = _manifest_workspace(tmp_path)
    report = build_machine_report(
        machine_id="host-central",
        roots=[scripts],
        manifest_path=manifest,
        runtime_audit=False,
        secret_scan=False,
    )
    headers = {"Authorization": f"Bearer {TEST_API_TOKEN}"}
    created = client.post(
        "/api/v1/machines",
        json={
            "machine_id": "host-central",
            "address": "central.example.invalid",
            "transport": "ssh",
        },
        headers=headers,
    )
    assert created.status_code == 200, created.text
    assert client.get(
        "/api/v1/machines/host-central/actions", headers=headers
    ).status_code == 503
    uploaded = client.post(
        "/api/v1/machines/host-central/inventory", json=report, headers=headers
    )
    assert uploaded.status_code == 200, uploaded.text
    assert uploaded.json()["inventory_summary"]["action_catalog_count"] == 1
    actions = client.get("/api/v1/machines/host-central/actions", headers=headers)
    assert actions.status_code == 200, actions.text
    body = actions.json()
    assert body["catalog_source"] == "inventory_report"
    assert body["total"] == 1
    assert body["manifest"] == str(manifest)
    action = body["items"][0]
    assert action["name"] == "test.echo"
    assert action["machine_id"] == "host-central"
    assert action["risk_level"] == "low"
    assert action["manifest_reference"] == "scripts/echo.sh"
    assert str(script.resolve()) not in actions.text

    bad_catalog = dict(
        report,
        action_catalog=[
            {
                "name": "test.echo",
                "machine_id": "host-central",
                "schema": {"type": "object"},
                "value": "must-not-be-stored",
            }
        ],
    )
    rejected = client.post(
        "/api/v1/machines/host-central/inventory",
        json=bad_catalog,
        headers=headers,
    )
    assert rejected.status_code == 422
    assert rejected.json()["code"] == "VALIDATION_ERROR"
    bad_machine = dict(
        report,
        action_catalog=[
            {
                "name": "test.echo",
                "machine_id": "other-host",
                "schema": {"type": "object"},
            }
        ],
    )
    assert client.post(
        "/api/v1/machines/host-central/inventory",
        json=bad_machine,
        headers=headers,
    ).status_code == 422
    empty_catalog = dict(
        report,
        action_catalog=[],
        action_catalog_error="ScriptManifestError",
    )
    assert client.post(
        "/api/v1/machines/host-central/inventory",
        json=empty_catalog,
        headers=headers,
    ).status_code == 200
    assert client.get(
        "/api/v1/machines/host-central/actions", headers=headers
    ).status_code == 503
