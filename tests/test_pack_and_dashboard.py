from __future__ import annotations

import json
import py_compile
import re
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
from conftest import AI_VALID_OUTPUT, create_incident, transition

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
        "/dashboard/overview/": (
            "数据面板",
            "overview-health-banner",
            "overview-kpi-machines-value",
            "overview-status-rows",
            "overview-trend",
            "perf-ai-diagnosis-value",
            "perf-memory-value",
            "agent-machine-rows",
            "ai-agent-providers",
            'data-page="overview"',
        ),
        "/dashboard/incidents/": (
            "故障事件中心",
            "incidents-summary-message",
            "incidents-kpi-total-value",
            "incidents-chart-status",
            "incidents-chart-severity",
            "incidents-chart-trend",
            "incidents-chart-services",
            "incidents-detail-link",
            "incidents-top-detail-link",
            'data-page="incidents"',
        ),
        "/dashboard/incidents/list/": (
            "故障事件列表",
            "incident-rows",
            "filter-machine",
            "status-message",
            "pagination",
            'data-page="incidents-list"',
        ),
        "/dashboard/incidents/INC-2026-TEST": (
            "Incident 详情",
            "告警/审计载荷（日志）",
            "人工处置",
            "detail-title",
            "detail-status-badge",
            "detail-next-step",
            "detail-next-step-text",
            "detail-summary",
            "alert-payload",
            "incident-actions",
            "timeline",
            "timeline-section",
            "approvals",
            "decision-section",
            "diagnosis-readable",
            "guidance-impact",
            "manual-forms",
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
            "dsh-pi-permission-mode-form",
            "dsh-pi-permission-mode",
            "dsh-pi-permissions",
            "dsh-pi-permissions-pagination",
            'data-page="incident"',
        ),
        "/dashboard/machines/": (
            "机器中心",
            "machines-summary-message",
            "machines-kpi-total-value",
            "machines-kpi-online-value",
            "machines-kpi-cpu-value",
            "machines-kpi-memory-value",
            "machines-kpi-gpu-value",
            "machines-chart-status",
            "machines-chart-environment",
            "machines-chart-health",
            "machines-chart-resources-cpu",
            "machines-chart-resources-other",
            "machines-detail-link",
            "machines-top-detail-link",
            "machines-quick-title",
            "machines-quick-list",
            "machines-quick-search",
            "machines-quick-attention-only",
            "machines-quick-clear",
            'data-page="machines"',
        ),
        "/dashboard/machines/list/": (
            "机器列表与注册",
            "machine-rows",
            "machine-form",
            "refresh-machines",
            "machine-list-filters",
            "machine-filter-q",
            "machine-filter-status",
            "machine-filter-environment",
            "machine-filter-transport",
            "machine-filter-clear",
            'data-page="machines-list"',
        ),
        "/dashboard/machines/ui-host": (
            "机器详情",
            "machine-detail-title",
            "machine-detail-caption",
            "machine-attention-summary",
            "machine-section-cards",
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
            "machine-filter-clear",
            'data-page="machine"',
        ),
        "/dashboard/machines/ui-host/scripts": (
            "machine-script-rows",
            "machine-script-pagination",
            'data-page="machine"',
        ),
        "/dashboard/machines/ui-host/runtime": (
            "machine-runtime-findings",
            "machine-runtime-pagination",
            'data-page="machine"',
        ),
        "/dashboard/machines/ui-host/secrets": (
            "machine-secret-findings",
            "machine-secret-pagination",
            'data-page="machine"',
        ),
        "/dashboard/machines/ui-host/notes": (
            "machine-unreadable-rows",
            "machine-duplicate-groups-pagination",
            'data-page="machine"',
        ),
        "/dashboard/machines/ui-host/history": (
            "machine-history-rows",
            "machine-history-pagination",
            'data-page="machine"',
        ),
        "/dashboard/machines/ui-host/actions": (
            "machine-action-rows",
            "machine-action-pagination",
            'data-page="machine"',
        ),
        "/dashboard/machines/ui-host/resources": (
            "machine-resource-summary",
            "machine-resource-gpu",
            "machine-resource-network",
            "machine-resource-history-rows",
            "machine-resource-history-pagination",
            'data-page="machine"',
        ),
        "/dashboard/network-security/": (
            "网络安全",
            "network-kpi-status-value",
            "network-kpi-today-attacks-value",
            "network-kpi-today-blocked-value",
            "network-kpi-attacks-window-value",
            "network-chart-attack-trend",
            "network-chart-attack-sources",
            "network-chart-attack-types",
            "network-chart-event-status",
            "network-chart-event-severity",
            "network-chart-event-trend",
            "network-chart-finding-kind",
            "network-chart-finding-severity",
            "network-chart-top-sources",
            "network-chart-top-event-types",
            "network-chart-block-status",
            "network-events-link",
            "network-blocklist-link",
            "network-exposure-link",
            'data-page="network-security"',
        ),
        "/dashboard/network-security/events/": (
            "网络攻击事件监控",
            "network-event-form",
            "network-event-rows",
            "network-event-pagination",
            "network-event-filters",
            "network-attack-daily-rows",
            "network-attack-daily-total",
            "network-attack-daily-pagination",
            "refresh-network-events",
            'data-page="network-security-events"',
        ),
        "/dashboard/network-security/blocklist/": (
            "预防封禁名单",
            "network-block-form",
            "network-block-rows",
            "network-block-pagination",
            "network-block-message",
            "refresh-network-blocklist",
            'data-page="network-security-blocklist"',
        ),
        "/dashboard/network-security/exposure/": (
            "暴露面与风险发现",
            "network-finding-filters",
            "network-finding-rows",
            "network-finding-pagination",
            "network-exposure-rows",
            "network-exposure-pagination",
            "network-drift",
            "network-exposure-detail",
            "refresh-network-exposure",
            'data-page="network-security-exposure"',
        ),
        "/dashboard/users/": (
            "用户管理",
            "user-entry-panel",
            "users-summary-message",
            "users-kpi-total-value",
            "users-chart-roles",
            "users-chart-active",
            "users-chart-credentials",
            "users-manage-link",
            "users-top-manage-link",
            'data-page="users"',
        ),
        "/dashboard/users/manage/": (
            "用户管理明细",
            "user-admin-panel",
            "user-admin-summary",
            "user-create-form",
            "user-rows",
            "platform-audit-panel",
            "platform-audit-rows",
            "platform-audit-refresh",
            'data-page="users-manage"',
        ),
        "/dashboard/audit/": (
            "审计查询",
            "audit-summary-message",
            "audit-kpi-total-value",
            "audit-chart-stage",
            "audit-chart-event-type",
            "audit-chart-trend",
            "audit-chart-operator",
            "audit-events-link",
            "audit-top-events-link",
            'data-page="audit"',
        ),
        "/dashboard/audit/events/": (
            "审计事件明细",
            "audit-form",
            "audit-rows",
            "audit-message",
            "audit-pagination",
            'data-page="audit-events"',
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
    assert client.get("/dashboard/machines/ui-host/unknown").status_code == 404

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
    assert "deriveIncidentView" in js_text
    assert "buildGuidanceImpact" in js_text
    assert "guidance-impact" in js_text
    assert "diagnosis-readable" in js_text
    assert "detail-next-step" in js_text
    assert "不代表批准" in js_text
    assert "superseded" in js_text
    assert "等待 dsh-pi 重新分析" in js_text
    assert "旧结论" in js_text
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
    assert "/api/v1/dashboard/overview" in js_text
    assert "renderOverview" in js_text
    assert "overview-kpi-machines" in js_text
    assert "agent-machine-rows" in js_text
    assert "dsh-pi/permission-mode" in js_text
    assert "dsh-pi/permission-requests" in js_text
    assert "submitDshPiPermissionDecision" in js_text
    assert "submitDshPiPermissionMode" in js_text
    assert "/api/v1/network-security/events" in js_text
    assert "/api/v1/network-security/overview" in js_text
    assert "/api/v1/network-security/blocklist/" in js_text
    assert "/api/v1/network-security/machines/" in js_text
    assert "network-event-rows" in js_text
    assert "network-block-approve" in js_text
    assert "network-exposure-drift" in js_text
    assert "loadNetworkSecurity" in js_text
    assert "/api/v1/dashboard/incidents/summary" in js_text
    assert "/api/v1/dashboard/machines/summary" in js_text
    assert "/api/v1/dashboard/users/summary" in js_text
    assert "/api/v1/dashboard/audit/summary" in js_text
    assert "initIncidentsEntryPage" in js_text
    assert "initMachinesEntryPage" in js_text
    assert "renderMachinesQuickList" in js_text
    assert "machineQuickMatches" in js_text
    assert "buildMachineListQuery" in js_text
    assert "syncMachineListUrl" in js_text
    assert "appendMachineDiffSection" in js_text
    assert "renderMachineSectionCards" in js_text
    assert "machine-attention-summary" in js_text
    assert "initUsersEntryPage" in js_text
    assert "initAuditEntryPage" in js_text
    assert "initNetworkSecurityEntryPage" in js_text
    assert "initNetworkSecurityEventsPage" in js_text
    assert "initNetworkSecurityBlocklistPage" in js_text
    assert "initNetworkSecurityExposurePage" in js_text
    assert "renderMachineResources" in js_text
    assert "loadMachineResources" in js_text
    assert "renderAttackTrend" in js_text
    assert "/api/v1/network-security/attacks" in js_text
    assert "/resources?limit=" in js_text
    assert "/api/v1/machines/" in js_text
    assert "innerHTML" not in js_text
    assert "refresh-network-overview" in js_text
    assert "network-refresh-overview" not in js_text
    assert "saveScrollMemory" in js_text
    assert "syncQueryState" in js_text
    assert "hrefWithReturnScroll" in js_text
    assert "restoreMachineSectionStateFromLocation" in js_text
    assert "syncMachineDetailUrl" in js_text
    assert "restoreMachinesEntryStateFromLocation" in js_text
    assert "syncMachinesEntryUrl" in js_text
    assert "syncIncidentDetailUrl" in js_text
    assert "permission_offset" in js_text
    assert "attack_offset" in js_text
    assert "detailHrefWithContext" in js_text
    assert "validDashboardFrom" in js_text
    assert "machineDiffSnapshot" in js_text
    assert "diff_snapshot" in js_text
    assert "networkDriftMachine" in js_text
    assert "networkExposureDetailMachine" in js_text
    assert "drift_machine" in js_text
    assert "detail_machine" in js_text
    assert "返回上一页" in js_text
    assert "approvalHistoryOpen" in js_text
    assert "permissionModeDirty" in js_text
    assert "userDrafts" in js_text
    assert "setSelectValue" in js_text
    assert "renderNetworkTableError" in js_text
    for query_key in (
        "scripts_status",
        "scripts_category",
        "scripts_q",
        "scripts_offset",
        "runtime_offset",
        "secrets_offset",
        "secret_unreadable_offset",
        "notes_offset",
        "duplicates_offset",
        "history_offset",
        "resources_offset",
        "actions_offset",
    ):
        assert query_key in js_text
    css_text = css.text
    defined_vars = set(re.findall(r"--([a-zA-Z0-9-]+)\s*:", css_text))
    used_vars = set(re.findall(r"var\(--([a-zA-Z0-9-]+)", css_text))
    assert used_vars <= defined_vars, sorted(used_vars - defined_vars)
    assert ".login-card h1" in css_text
    assert ".next-step-diagnosis" in css_text
    assert ".overview-trend > .overview-bar-empty" in css_text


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


def test_dashboard_frontend_derives_handoff_state_and_guidance_impact():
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
        "const d=window.AIOPS_DASHBOARD;"
        "const future=new Date(Date.now()+600000).toISOString();"
        "const hashA='sha256:'+'a'.repeat(64);"
        "const hashB='sha256:'+'b'.repeat(64);"
        "const oldDiagEvent={id:1,event_type:'ai_diagnosis_received',created_at:'2026-12-26T00:00:00Z',operator:'system',output:{proposed_action:'service.restart',risk_level:'medium',require_human:true,confidence:0.8}};"
        "const guidanceEvent={id:2,event_type:'operator_guidance',created_at:'2026-12-26T00:01:00Z',operator:'oncall',output:{guidance:'先检查日志'}};"
        "const newDiagEvent={id:3,event_type:'ai_diagnosis_received',created_at:'2026-12-26T00:02:00Z',operator:'system',output:{proposed_action:'service.status',risk_level:'low',require_human:false,confidence:0.9}};"
        "const oldApproval={approval_id:'apr-old',approved_action:'service.restart',approved_params_hash:hashA,decision:'superseded',expires_at:future,created_at:'2026-12-26T00:00:10Z'};"
        "const pendingApproval={...oldApproval,decision:'pending'};"
        "const newApproval={approval_id:'apr-new',approved_action:'service.status',approved_params_hash:hashB,decision:'pending',expires_at:future,created_at:'2026-12-26T00:02:10Z'};"
        "const guidance={guidance:'先检查日志',operator:'oncall',requested_at:'2026-12-26T00:01:00Z',request_id:'g1',previous_status:'AWAITING_HUMAN'};"
        "const waitingIncident={status:'AI_ANALYZING',triage_guidance:guidance,ai_diagnosis:{diagnosis:'旧诊断结论',recommendation:'重启服务',proposed_action:'service.restart',risk_level:'medium'}};"
        "const waiting=d.deriveIncidentView(waitingIncident,[oldDiagEvent,guidanceEvent],[pendingApproval]);"
        "const pendingIncident={status:'AWAITING_HUMAN',ai_diagnosis:{diagnosis:'服务异常',recommendation:'重启服务',proposed_action:'service.restart',risk_level:'medium'}};"
        "const pending=d.deriveIncidentView(pendingIncident,[oldDiagEvent],[pendingApproval]);"
        "const answeredIncident={status:'AWAITING_HUMAN',triage_guidance:guidance,ai_diagnosis:{diagnosis:'新诊断结论',recommendation:'回滚发布',proposed_action:'service.status',risk_level:'medium'}};"
        "const answered=d.deriveIncidentView(answeredIncident,[oldDiagEvent,guidanceEvent,newDiagEvent],[oldApproval,newApproval]);"
        "const closed=d.deriveIncidentView({status:'CLOSED',ai_diagnosis:null},[], [{...oldApproval,decision:'approved'}]);"
        "const checks=["
        "waiting.waitingForReanalysis===true,"
        "waiting.diagnosisIsOld===true,"
        "waiting.diagnosisLabel.includes('旧结论')&&waiting.diagnosisLabel.includes('等待重新分析'),"
        "waiting.nextStep.includes('重新分析')&&waiting.guidance.guidance==='先检查日志',"
        "pending.actionableApprovals.length===1&&pending.activePendingApproval.approval_id==='apr-old',"
        "pending.riskLevel==='medium'&&pending.nextStep.includes('批准')&&pending.nextStep.includes('拒绝'),"
        "pending.guidanceImpact.includes('替代')&&pending.guidanceImpact.includes('superseded')&&pending.guidanceImpact.includes('不代表批准'),"
        "answered.waitingForReanalysis===false&&answered.diagnosisIsOld===false&&answered.diagnosisAfterGuidance===true,"
        "answered.diagnosisLabel.includes('最新诊断')&&answered.actionableApprovals.length===1,"
        "answered.activePendingApproval.approval_id==='apr-new'&&answered.sortedApprovals[0].approval_id==='apr-new',"
        "closed.mutable===false&&closed.actionableApprovals.length===0&&closed.nextStep.includes('已关闭')&&closed.nextStep.includes('无待办'),"
        "closed.waitingForReanalysis===false,"
        "d.approvalBlockedReason(pendingIncident,{...oldApproval,decision:'superseded'}).includes('提示词替代')"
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


def test_dashboard_overview_api_aggregates_health_performance_and_agents(
    client, auth_headers
):
    assert client.get("/api/v1/dashboard/overview").status_code == 401
    machine_id = "overview-host"
    created_machine = client.post(
        "/api/v1/machines",
        json={
            "machine_id": machine_id,
            "name": "Overview Host",
            "address": "127.0.0.1",
            "transport": "local",
            "environment": "production",
        },
        headers=auth_headers,
    )
    assert created_machine.status_code in {200, 201}, created_machine.text
    heartbeat = client.post(
        f"/api/v1/machines/{machine_id}/heartbeat", headers=auth_headers
    )
    assert heartbeat.status_code == 200, heartbeat.text
    inventory = client.post(
        f"/api/v1/machines/{machine_id}/inventory",
        json={
            "schema_version": 1,
            "machine_id": machine_id,
            "generated_at": "2026-12-26T00:00:00Z",
            "roots": [],
            "counts": {"scanned": 2, "managed": 1, "ignored": 0, "unmanaged": 1},
            "manifest_scripts": [],
            "scripts": [],
            "ok": True,
            "inventory_ok": True,
            "runtime_ok": True,
            "runtime_bindings": {
                "schema_version": 1,
                "generated_at": "2026-12-26T00:00:00Z",
                "inventory": f"machine:{machine_id}",
                "references_count": 0,
                "classification_counts": {},
                "uncovered_references": [],
                "references": [],
                "ok": True,
            },
        },
        headers=auth_headers,
    )
    assert inventory.status_code == 200, inventory.text

    incident = client.post(
        "/api/v1/incidents",
        json={
            "source": "alertmanager",
            "service": "payments",
            "target": machine_id,
            "machine_id": machine_id,
            "severity": "high",
            "fingerprint": "overview-fp-1",
            "alert": {"alert_name": "HighErrorRate"},
            "occurred_at": "2026-12-26T00:00:00Z",
        },
        headers=auth_headers,
    )
    assert incident.status_code == 201, incident.text
    incident_id = incident.json()["incident_id"]
    transition(client, auth_headers, incident_id, "REMEDIATING")
    transition(client, auth_headers, incident_id, "AI_ANALYZING")
    diagnosis_payload = dict(AI_VALID_OUTPUT)
    diagnosis_payload["incident_id"] = incident_id
    diagnosis = client.post(
        f"/api/v1/incidents/{incident_id}/ai-diagnosis",
        json=diagnosis_payload,
        headers=auth_headers,
    )
    assert diagnosis.status_code == 200, diagnosis.text
    job = client.post(
        "/api/v1/jobs",
        json={
            "action": "service.restart",
            "target": machine_id,
            "machine_id": machine_id,
            "incident_id": incident_id,
            "params": {"service": "payments"},
        },
        headers=auth_headers,
    )
    assert job.status_code == 201, job.text

    response = client.get("/api/v1/dashboard/overview", headers=auth_headers)
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["generated_at"]
    assert data["scope"] == {"restricted": False, "machine_ids": None}
    health = data["health"]
    assert health["incidents"]["total"] >= 1
    assert health["incidents"]["active"] >= 1
    assert health["incidents"]["by_status"]["AWAITING_HUMAN"] >= 1
    assert health["approvals"]["pending"] >= 1
    assert health["approvals"]["decisions"]["pending"] >= 1
    assert health["machines"]["total"] == 1
    assert health["machines"]["online"] == 1
    assert health["machines"]["inventory_ok"] == 1
    assert health["machines"]["runtime_ok"] == 1
    assert health["jobs"]["total"] >= 1
    assert health["jobs"]["by_status"]["QUEUED"] == 1
    assert health["jobs"]["by_source"]["manual"]["total"] >= 1
    assert health["state"] in {"healthy", "attention"}

    performance = data["performance"]
    for key in (
        "ai_diagnosis",
        "alert_detection",
        "incident_close",
        "approval_wait",
        "job_execution",
        "job_queue_wait",
    ):
        assert performance["latency"][key]["samples"] >= 0
    assert performance["resources"]["database_status"] == "ok"
    assert performance["resources"]["process_memory_mb"] is not None

    machine_agents = data["agents"]["machines"]
    assert machine_agents["items"][0]["machine_id"] == machine_id
    assert machine_agents["items"][0]["inventory_ok"] is True
    assert machine_agents["items"][0]["runtime_ok"] is True
    assert machine_agents["items"][0]["counts"]["scanned"] == 2
    ai_agents = data["agents"]["ai"]
    assert ai_agents["diagnoses_total"] == 1
    assert ai_agents["diagnosis_events_30d"] == 1
    assert ai_agents["providers"][0]["count"] == 1
    assert ai_agents["actions"][0]["action"] == "service.restart"
    assert ai_agents["require_human"] >= 1


def test_dashboard_overview_applies_machine_scope(client, auth_headers):
    for machine_id in ("scope-a", "scope-b"):
        response = client.post(
            "/api/v1/machines",
            json={
                "machine_id": machine_id,
                "address": f"{machine_id}.example.invalid",
                "transport": "local",
            },
            headers=auth_headers,
        )
        assert response.status_code in {200, 201}, response.text
    incident = client.post(
        "/api/v1/incidents",
        json={
            "source": "alertmanager",
            "service": "payments",
            "target": "scope-a",
            "machine_id": "scope-a",
            "severity": "high",
            "fingerprint": "overview-scope-a",
            "alert": {"alert_name": "HighErrorRate"},
        },
        headers=auth_headers,
    )
    assert incident.status_code == 201, incident.text
    user = client.post(
        "/api/v1/users",
        json={
            "username": "overview-viewer",
            "display_name": "Overview Viewer",
            "role": "viewer",
            "machine_scope": ["scope-b"],
        },
        headers=auth_headers,
    )
    assert user.status_code == 200, user.text
    user_id = user.json()["user_id"]
    created = client.post(
        f"/api/v1/users/{user_id}/tokens",
        json={"label": "overview-scope"},
        headers=auth_headers,
    )
    assert created.status_code == 200, created.text
    scoped_headers = {"Authorization": f"Bearer {created.json()['token']}"}
    response = client.get("/api/v1/dashboard/overview", headers=scoped_headers)
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["scope"] == {"restricted": True, "machine_ids": ["scope-b"]}
    assert data["health"]["incidents"]["total"] == 0
    assert data["health"]["machines"]["total"] == 1
    assert data["agents"]["machines"]["items"][0]["machine_id"] == "scope-b"
