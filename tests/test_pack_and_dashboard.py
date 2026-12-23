from __future__ import annotations

import json
import py_compile
import shutil
import subprocess
import sys
from pathlib import Path

import jsonschema
import pytest
import yaml

from aiops.validation_samples import (
    SAMPLE_AI_OUTPUT,
    SAMPLE_CALLBACK_INPUT,
    SAMPLE_WRAPPER_OUTPUT,
)
from conftest import create_incident, transition

REPO = Path(__file__).resolve().parents[1]
PACKS = REPO / "stackstorm" / "packs"


def test_pack_yaml_files_and_actions_are_valid():
    action_names = set()
    workflow_names = set()
    for pack_dir in sorted(PACKS.iterdir()):
        if not pack_dir.is_dir():
            continue
        pack_file = pack_dir / "pack.yaml"
        assert pack_file.is_file()
        pack_meta = yaml.safe_load(pack_file.read_text(encoding="utf-8"))
        assert pack_meta["name"] == pack_dir.name
        assert pack_meta["version"]

        for yaml_file in sorted((pack_dir / "rules").glob("*.yaml")):
            data = yaml.safe_load(yaml_file.read_text(encoding="utf-8"))
            assert data["name"]
            assert data["trigger"]["type"] == "core.st2.webhook"
            assert data["action"]["ref"].startswith("aiops.")

        for workflow_file in sorted((pack_dir / "workflows").glob("*.yaml")):
            data = yaml.safe_load(workflow_file.read_text(encoding="utf-8"))
            assert data["version"] == "1.0"
            assert isinstance(data["tasks"], dict) and data["tasks"]
            workflow_names.add(workflow_file.stem)

        for metadata_file in sorted((pack_dir / "actions").glob("*.yaml")):
            data = yaml.safe_load(metadata_file.read_text(encoding="utf-8"))
            assert data["pack"] == pack_dir.name
            assert data["runner_type"] == "python-script"
            assert data["enabled"] is True
            entry = metadata_file.parent / data["entry_point"]
            assert entry.is_file(), f"missing entry_point {entry}"
            assert isinstance(data.get("parameters", {}), dict)
            action_names.add(data["name"])

        for python_file in sorted(pack_dir.rglob("*.py")):
            py_compile.compile(str(python_file), doraise=True)

    # Every rule and workflow action reference resolves to a pack action/workflow
    # (or a built-in core action).
    known = {f"{pack_dir.name}.{name}" for pack_dir in PACKS.iterdir() if pack_dir.is_dir() for name in action_names}
    known |= {
        f"aiops.{name}" for name in workflow_names
    }
    for pack_dir in PACKS.iterdir():
        if not pack_dir.is_dir():
            continue
        for rule_file in (pack_dir / "rules").glob("*.yaml"):
            rule = yaml.safe_load(rule_file.read_text(encoding="utf-8"))
            assert rule["action"]["ref"] in known, (rule_file, rule["action"]["ref"])
        for workflow_file in (pack_dir / "workflows").glob("*.yaml"):
            workflow = yaml.safe_load(workflow_file.read_text(encoding="utf-8"))
            for task_name, task in workflow["tasks"].items():
                ref = task.get("action")
                assert ref, (workflow_file, task_name)
                if not ref.startswith("core."):
                    assert ref in known, (workflow_file, task_name, ref)

    assert "aiops.ingest_event" in known
    assert "aiops.approval_recovery" in known
    assert "aiops.openclaw_diagnose" in known
    assert ("ops_ai.openclaw_diagnose") in known

    ai_workflow = yaml.safe_load(
        (PACKS / "aiops" / "workflows" / "ai_analysis.yaml").read_text(
            encoding="utf-8"
        )
    )
    assert ai_workflow["tasks"]["diagnose"]["input"]["write_to_api"] is False
    assert "notify_human" in ai_workflow["tasks"]

    # No pack file references protected workspace secret files.
    for path in PACKS.rglob("*"):
        if path.is_file() and path.suffix in {".yaml", ".yml", ".py", ".json", ".md"}:
            text = path.read_text(encoding="utf-8")
            for forbidden in (
                "linxi-chat-secrets.env",
                "notification-callback-secret.txt",
            ):
                assert forbidden not in text


def test_pack_json_schemas_are_valid_and_accept_contract_samples():
    schema_dir = PACKS / "aiops" / "schemas"
    schemas = {
        path.name: json.loads(path.read_text(encoding="utf-8"))
        for path in schema_dir.glob("*.json")
    }
    assert set(schemas) == {
        "action-wrapper.input.schema.json",
        "action-wrapper.output.schema.json",
        "ai-diagnosis.output.schema.json",
        "approval-callback.input.schema.json",
    }
    for name, schema in schemas.items():
        jsonschema.Draft202012Validator.check_schema(schema)

    jsonschema.validate(
        SAMPLE_WRAPPER_OUTPUT,
        schemas["action-wrapper.output.schema.json"],
        cls=jsonschema.Draft202012Validator,
    )
    jsonschema.validate(
        SAMPLE_AI_OUTPUT,
        schemas["ai-diagnosis.output.schema.json"],
        cls=jsonschema.Draft202012Validator,
    )
    jsonschema.validate(
        SAMPLE_CALLBACK_INPUT,
        schemas["approval-callback.input.schema.json"],
        cls=jsonschema.Draft202012Validator,
    )
    # Negative control: unknown fields are rejected by pack schemas.
    bad = {**SAMPLE_AI_OUTPUT, "unexpected": True}
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(
            bad,
            schemas["ai-diagnosis.output.schema.json"],
            cls=jsonschema.Draft202012Validator,
        )


def test_dashboard_assets_and_serving(client):
    root = client.get("/", follow_redirects=False)
    assert root.status_code in {302, 307, 308}
    assert root.headers["location"] == "/dashboard/"

    page = client.get("/dashboard/")
    assert page.status_code == 200
    html = page.text
    assert 'data-page="login"' in html
    assert "login-view" in html
    assert "/dashboard/app.js" in html
    assert "/dashboard/styles.css" in html

    pages = {
        "/dashboard/incidents/": (
            "故障事件中心",
            "incident-rows",
            "filter-machine",
            "status-message",
            "pagination",
            'data-page="incidents"',
        ),
        "/dashboard/incidents/INC-2026-TEST": (
            "Incident 详情",
            "告警/审计载荷（日志）",
            "人工处置",
            "detail-title",
            "detail-status-badge",
            "detail-summary",
            "alert-payload",
            "incident-actions",
            "timeline",
            "approvals",
            "ack-form",
            "ack-note",
            "close-form",
            "close-note",
            "guidance-form",
            "guidance-note",
            "current-guidance",
            "handling-form",
            "ai-diagnosis",
            "resolution",
            "detail-message",
            'data-page="incident"',
        ),
        "/dashboard/machines/": (
            "机器中心",
            "machine-rows",
            "machine-form",
            "refresh-machines",
            'data-page="machines"',
        ),
        "/dashboard/machines/ui-host": (
            "机器详情",
            "machine-detail-title",
            "machine-runtime-findings",
            "machine-secret-findings",
            "machine-inventory-notes",
            "脱敏凭据扫描",
            "不可读文件与重复组",
            "盘点上报历史",
            "machine-history-total",
            "machine-history-rows",
            "快照差异",
            "machine-diff",
            "machine-script-rows",
            "machine-action-rows",
            'data-page="machine"',
        ),
        "/dashboard/users/": (
            "用户管理",
            "user-admin-panel",
            "user-admin-summary",
            "user-create-form",
            "user-rows",
            "platform-audit-panel",
            "platform-audit-rows",
            "platform-audit-refresh",
            'data-page="users"',
        ),
        "/dashboard/audit/": (
            "审计查询",
            "audit-form",
            "audit-rows",
            "audit-message",
            'data-page="audit"',
        ),
    }
    for path, expected_items in pages.items():
        response = client.get(path)
        assert response.status_code == 200, path
        for expected in expected_items:
            assert expected in response.text, (path, expected)
        lowered = response.text.lower()
        assert "token" not in lowered
        assert "api-token" not in lowered
        assert "sessionstorage" not in lowered
        assert "token=" not in lowered

    js = client.get("/dashboard/app.js")
    css = client.get("/dashboard/styles.css")
    assert js.status_code == 200
    assert css.status_code == 200
    js_text = js.text
    assert "textContent" in js_text
    assert "innerHTML" not in js_text
    assert "token" not in js_text.lower()
    assert "sessionStorage" not in js_text
    assert "localStorage" not in js_text
    assert "credentials: \"same-origin\"" in js_text
    assert "/api/v1/auth/login" in js_text
    assert "/api/v1/auth/logout" in js_text
    assert "approvalActionable" in js_text
    assert "audit/events" in js_text
    assert "auth/whoami" in js_text
    assert "legacyHashTarget" in js_text
    assert "/dashboard/incidents/" in js_text
    assert "/dashboard/machines/" in js_text
    assert "ack-form" in js_text
    assert "close-form" in js_text
    assert "guidance-form" in js_text
    assert "/guidance" in js_text
    assert "window.location.assign" in js_text
    assert "machine_id" in js_text
    assert "/scripts?" in js_text
    assert "/actions" in js_text
    assert "secret_scan" in js_text
    assert "machine-secret-findings" in js_text
    assert "machine-inventory-notes" in js_text
    assert "unreadable_policy_categories" in js_text
    assert "duplicate_groups" in js_text
    assert "machine-history-rows" in js_text
    assert "/inventory/history" in js_text
    assert "renderMachineHistory" in js_text
    assert "inventory_changes" in js_text
    assert "scripts_metadata_changed" in js_text
    assert "action_catalog_changed" in js_text
    assert "machine-diff" in js_text
    assert "machine-diff-button" in js_text
    assert "/inventory/diff?to_snapshot_id=" in js_text
    assert "renderMachineDiff" in js_text
    assert "/ack" in js_text
    assert "/resolve" in js_text
    assert "manual_close" in js_text
    assert "incidentMutable" in js_text
    assert "alert-payload" in js_text
    assert "machine_scope" in js_text
    assert "user-admin-panel" in js_text
    assert "user-admin-summary" in js_text
    assert "user-display-name" in js_text
    assert "/api/v1/users" in js_text
    assert "/api/v1/audit/platform" in js_text
    assert "renderPlatformAudit" in js_text
    assert "innerHTML" not in js_text


def test_dashboard_frontend_blocks_non_actionable_approvals():
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    app_js = REPO / "dashboard" / "app.js"
    check = subprocess.run(
        [node, "--check", str(app_js)],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert check.returncode == 0, check.stderr

    script = (
        "const path=process.argv[1];"
        "global.window={};"
        "global.document={body:{getAttribute:()=>'login'},getElementById:()=>({addEventListener(){},value:''}),addEventListener(){},createElement(){return {}}};"
        "require(path);"
        "const gate=window.AIOPS_DASHBOARD.approvalActionable;"
        "const mutable=window.AIOPS_DASHBOARD.incidentMutable;"
        "const future=new Date(Date.now()+60000).toISOString();"
        "const base={decision:'pending',approval_id:'a',approved_action:'service.restart',approved_params_hash:'sha256:'+'a'.repeat(64),expires_at:future};"
        "const checks=["
        "gate({status:'AWAITING_HUMAN'},base)===true,"
        "gate({status:'AWAITING_HUMAN'},{...base,decision:'rejected'})===false,"
        "gate({status:'AWAITING_HUMAN'},{...base,decision:'approved'})===false,"
        "gate({status:'REMEDIATING'},base)===false,"
        "gate({status:'AWAITING_HUMAN'},{...base,approved_params_hash:'sha256:unbound'})===false,"
        "gate({status:'AWAITING_HUMAN'},{...base,expires_at:new Date(Date.now()-1000).toISOString()})===false,"
        "mutable({status:'RECEIVED'})===true,"
        "mutable({status:'AWAITING_HUMAN'})===true,"
        "mutable({status:'CLOSED'})===false,"
        "mutable({status:'SUPPRESSED'})===false"
        "];"
        "console.log(JSON.stringify(checks));"
        "process.exit(checks.every(Boolean)?0:1);"
    )
    completed = subprocess.run(
        [node, "-e", script, str(app_js)],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr


def test_dashboard_serves_incident_api_audit_link(client, auth_headers):
    # The dashboard's data dependency (Incident API) remains authenticated.
    assert client.get("/api/v1/audit/events").status_code == 401
    response = client.get("/api/v1/audit/events", headers=auth_headers)
    assert response.status_code == 200
    assert "items" in response.json()


def test_metrics_expose_platform_counters(client, auth_headers):
    incident = create_incident(client, auth_headers, fingerprint="fp-metrics")
    create_incident(client, auth_headers, fingerprint="fp-metrics")
    transition(client, auth_headers, incident["incident_id"], "REMEDIATING")
    response = client.get("/metrics")
    assert response.status_code == 200
    text = response.text
    assert "aiops_incidents_received_total" in text
    assert "aiops_incidents_deduplicated_total" in text
    assert "aiops_incident_transitions_total" in text
    assert "token" not in text.lower()
