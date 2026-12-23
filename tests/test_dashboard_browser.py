from __future__ import annotations

import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx
import pytest

from conftest import TEST_API_TOKEN

REPO = Path(__file__).resolve().parents[1]


def _free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_dashboard_machine_and_incident_browser_flow(tmp_path, monkeypatch):
    sync_api = pytest.importorskip("playwright.sync_api")
    monkeypatch.setenv("TMPDIR", str(tmp_path / "browser-tmp"))
    (tmp_path / "browser-tmp").mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "browser-tmp"))

    server_db = tmp_path / "browser.db"
    manifest = tmp_path / "manifest.yaml"
    script = tmp_path / "echo.sh"
    script.write_text("#!/usr/bin/env bash\necho should-not-run\n", encoding="utf-8")
    script_digest = hashlib.sha256(script.read_bytes()).hexdigest()
    manifest.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "scripts": [
                    {
                        "action": "test.echo",
                        "script": str(script),
                        "sha256": script_digest,
                        "reference": "scripts/echo.sh",
                        "source": "browser-test",
                        "category": "test",
                        "description": "browser test action",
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

    port = _free_port()
    base = f"http://127.0.0.1:{port}"
    log_path = tmp_path / "uvicorn.log"
    env = {
        **os.environ,
        "AIOPS_DATABASE_URL": f"sqlite:///{server_db}",
        "AIOPS_API_TOKEN": TEST_API_TOKEN,
        "AIOPS_WEBHOOK_TOKEN": "",
        "AIOPS_CALLBACK_SECRET": "browser-test-callback-secret",
        "AIOPS_REPOSITORY_ROOT": str(REPO),
        "AIOPS_ACTION_STATE_DB": str(tmp_path / "action-state.db"),
        "AIOPS_ALLOWED_TARGETS": "local",
        "AIOPS_LINUX_ALLOWED_HOSTS": "local",
        "AIOPS_MACHINE_REGISTRY": "",
        "AIOPS_SCRIPT_MANIFEST": "",
    }
    with log_path.open("w", encoding="utf-8") as log_file:
        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "aiops.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
            ],
            cwd=REPO,
            env=env,
            stdout=log_file,
            stderr=subprocess.STDOUT,
        )
    headers = _headers(TEST_API_TOKEN)
    screenshot_machine = REPO / "data" / "dashboard-browser-machine-task013.png"
    screenshot_incident = REPO / "data" / "dashboard-browser-incident-task013.png"
    screenshot_users = REPO / "data" / "dashboard-browser-users-task017.png"
    screenshot_machine.parent.mkdir(parents=True, exist_ok=True)
    try:
        deadline = time.time() + 20
        healthy = False
        with httpx.Client(base_url=base, timeout=10, trust_env=False) as client:
            while time.time() < deadline:
                try:
                    if client.get("/health").status_code == 200:
                        healthy = True
                        break
                except Exception:
                    time.sleep(0.2)
            assert healthy, log_path.read_text(encoding="utf-8", errors="replace")[-2000:]
            user = client.post(
                "/api/v1/users",
                json={"username": "ui-operator", "role": "operator"},
                headers=headers,
            )
            assert user.status_code == 200, user.text
            token_info = client.post(
                f"/api/v1/users/{user.json()['user_id']}/tokens",
                json={"label": "browser"},
                headers=headers,
            )
            assert token_info.status_code == 200, token_info.text
            operator_token = token_info.json()["token"]
            admin_user = client.post(
                "/api/v1/users",
                json={"username": "ui-admin", "role": "admin"},
                headers=headers,
            )
            assert admin_user.status_code == 200, admin_user.text
            admin_token_info = client.post(
                f"/api/v1/users/{admin_user.json()['user_id']}/tokens",
                json={"label": "browser-admin"},
                headers=headers,
            )
            assert admin_token_info.status_code == 200, admin_token_info.text
            admin_token = admin_token_info.json()["token"]
            machine = client.post(
                "/api/v1/machines",
                json={
                    "machine_id": "ui-host",
                    "name": "UI Host",
                    "address": "ui-host.example.invalid",
                    "transport": "ssh",
                    "environment": "test",
                    "tags": ["browser"],
                },
                headers=headers,
            )
            assert machine.status_code == 200, machine.text
            report = {
                "schema_version": 1,
                "machine_id": "ui-host",
                "generated_at": "2026-12-22T12:50:00Z",
                "manifest": str(manifest),
                "policy": None,
                "policy_rule_count": 1,
                "roots": [],
                "counts": {
                    "scanned": 3,
                    "managed": 1,
                    "ignored": 1,
                    "duplicate": 1,
                    "unmanaged": 0,
                    "unreadable": 1,
                },
                "policy_categories": {"security_blocked": 1},
                "unreadable_policy_categories": {"root_owned_dependency": 1},
                "manifest_scripts": [
                    {
                        "action": "test.echo",
                        "path": str(script),
                        "reference": "scripts/echo.sh",
                        "status": "ok",
                    }
                ],
                "duplicate_groups": [
                    {
                        "sha256": "c" * 64,
                        "paths": ["/home/ops/a.sh", "/home/ops/c.sh"],
                        "managed_paths": ["/home/ops/a.sh"],
                        "dispositioned_paths": [],
                        "unreviewed_paths": ["/home/ops/c.sh"],
                    }
                ],
                "scripts": [
                    {
                        "path": "/home/ops/a.sh",
                        "status": "managed",
                        "sha256": "a" * 64,
                        "duplicate_count": 1,
                    },
                    {
                        "path": "/home/ops/b.py",
                        "status": "ignored",
                        "policy_category": "security_blocked",
                        "policy_reason": "hardcoded credential",
                        "sha256": "b" * 64,
                        "duplicate_count": 1,
                    },
                    {
                        "path": "/home/ops/c.sh",
                        "status": "duplicate",
                        "sha256": "c" * 64,
                        "duplicate_count": 2,
                    },
                ],
                "unreadable": [
                    {
                        "path": "/usr/local/bin/send_sms.py",
                        "error": "PermissionError",
                        "policy_category": "root_owned_dependency",
                        "policy_reason": "root-owned dependency",
                    }
                ],
                "ok": False,
                "inventory_ok": True,
                "runtime_ok": False,
                "runtime_bindings": {
                    "schema_version": 1,
                    "generated_at": "2026-12-22T12:50:00Z",
                    "inventory": "machine:ui-host",
                    "references_count": 1,
                    "classification_counts": {"missing_path": 1},
                    "uncovered_references": [
                        {
                            "source_type": "systemd",
                            "unit": "/etc/systemd/system/ui-gap.service",
                            "directive": "ExecStart",
                            "script_path_candidate": "/home/ops/missing.sh",
                            "inventory_classification": "missing_path",
                        }
                    ],
                    "references": [],
                    "ok": False,
                },
                "secret_ok": False,
                "secret_scan": {
                    "schema_version": 1,
                    "generated_at": "2026-12-22T12:50:00Z",
                    "scanned_files": 3,
                    "findings_count": 1,
                    "findings": [
                        {
                            "path": "/home/ops/c.sh",
                            "line": 2,
                            "kind": "sensitive_assignment",
                            "key": "password",
                            "severity": "high",
                            "fingerprint": "secret-scan-" + "d" * 24,
                        }
                    ],
                    "unreadable": [],
                    "counts_by_severity": {"high": 1},
                    "counts_by_kind": {"sensitive_assignment": 1},
                    "ok": False,
                },
                "action_catalog": [
                    {
                        "name": "test.echo",
                        "description": "browser test action",
                        "timeout_seconds": 7.0,
                        "retry_policy": {
                            "max_attempts": 1,
                            "backoff_seconds": 0,
                            "decided_by": "stackstorm",
                        },
                        "idempotency_key": None,
                        "health_check": False,
                        "risk_level": "low",
                        "requires_human": False,
                        "auto_execute": True,
                        "read_only": True,
                        "deduplicate": False,
                        "targets": None,
                        "category": "test",
                        "source_script": "scripts/echo.sh",
                        "schema": {
                            "type": "object",
                            "properties": {"message": {"type": "string"}},
                            "required": [],
                            "additionalProperties": False,
                        },
                        "machine_id": "ui-host",
                        "manifest_reference": "scripts/echo.sh",
                    }
                ],
                "action_catalog_error": None,
            }
            upload = client.post(
                "/api/v1/machines/ui-host/inventory",
                json=report,
                headers=headers,
            )
            assert upload.status_code == 200, upload.text
            incident = client.post(
                "/api/v1/incidents",
                json={
                    "source": "script-audit",
                    "service": "script-management",
                    "target": "ui-host",
                    "machine_id": "ui-host",
                    "severity": "high",
                    "fingerprint": "browser-e2e-incident-1",
                    "alert": {
                        "alert_name": "ScriptRuntimeReferenceUncovered",
                        "kind": "runtime_binding_uncovered",
                        "path": "/home/ops/missing.sh",
                        "classification": "missing_path",
                    },
                },
                headers=headers,
            )
            assert incident.status_code == 201, incident.text
            incident_id = incident.json()["incident_id"]

        with sync_api.sync_playwright() as playwright:
            try:
                browser = playwright.chromium.launch(headless=True)
            except Exception as exc:  # pragma: no cover - optional browser runtime
                pytest.skip(f"playwright chromium unavailable: {exc}")
            context = browser.new_context()
            page = context.new_page()
            console_errors: list[str] = []
            page.on(
                "console",
                lambda message: console_errors.append(message.text)
                if message.type == "error"
                else None,
            )
            page.goto(base + "/dashboard/")
            page.wait_for_load_state("networkidle")
            page.fill("#api-token", operator_token)
            page.click("#save-token")
            page.wait_for_function(
                "document.querySelector('#status-message').textContent.includes('共 1 条 Incident')"
                " && document.querySelectorAll('#machine-rows tr').length > 0",
                timeout=10000,
            )
            assert "hidden" in page.locator("#user-admin-panel").get_attribute("class")
            machine_row = page.locator("#machine-rows tr").first.inner_text()
            assert "ui-host" in machine_row
            assert "runtime 异常(1)" in machine_row and "secret 发现(1)" in machine_row
            page.locator("#machine-rows tr").first.click()
            page.wait_for_function(
                "document.querySelector('#machine-detail-title').textContent.includes('ui-host')"
                " && document.querySelectorAll('#machine-script-rows tr').length === 3"
                " && document.querySelectorAll('#machine-action-rows tr').length === 1"
                " && document.querySelector('#machine-history-rows').textContent.includes('scanned 3 / managed 1 / unmanaged 0')",
                timeout=10000,
            )
            assert "/home/ops/missing.sh" in page.locator("#machine-runtime-findings").inner_text()
            secret_text = page.locator("#machine-secret-findings").inner_text()
            assert "/home/ops/c.sh" in secret_text and '"key": "password"' in secret_text
            notes_text = page.locator("#machine-inventory-notes").inner_text()
            assert "/usr/local/bin/send_sms.py" in notes_text
            assert "root_owned_dependency" in notes_text
            assert '"unreviewed_paths"' in notes_text and "/home/ops/c.sh" in notes_text
            action_table = page.locator("#machine-action-rows").inner_text()
            assert "test.echo" in action_table and "否" in action_table
            assert page.locator("#machine-history-total").inner_text() == "共 1 条盘点上报历史"
            history_table = page.locator("#machine-history-rows").inner_text()
            assert "scanned 3 / managed 1 / unmanaged 0" in history_table
            assert "首次上报" in history_table
            assert page.locator("#machine-diff").inner_text() == "选择历史记录的“查看差异”显示快照对比"
            page.locator("#machine-history-rows .machine-diff-button").click()
            page.wait_for_function(
                "document.querySelector('#machine-diff').textContent.includes('\"available\": false')",
                timeout=10000,
            )
            assert "Snapshot" in page.locator("#machine-detail-panel .table-wrap").first.locator("thead").inner_text()
            page.screenshot(path=str(screenshot_machine), full_page=True)

            page.locator("#machine-filter-status").fill("ignored")
            page.locator("#machine-script-filters button[type=submit]").click()
            page.wait_for_function(
                "document.querySelectorAll('#machine-script-rows tr').length === 1"
                " && document.querySelector('#machine-script-rows').textContent.includes('/home/ops/b.py')",
                timeout=10000,
            )

            page.locator("#incident-rows tr").first.click()
            page.wait_for_function(
                "document.querySelector('#detail-title').textContent.includes('RECEIVED')"
                " && document.querySelector('#alert-payload').textContent.includes('ScriptRuntimeReferenceUncovered')",
                timeout=10000,
            )
            alert_text = page.locator("#alert-payload").inner_text()
            assert "/home/ops/missing.sh" in alert_text and "missing_path" in alert_text
            actions_box = page.locator("#incident-actions")
            assert actions_box.locator("button", has_text="查看机器详情").count() == 1
            assert actions_box.locator("button", has_text="确认告警").count() == 1
            assert actions_box.locator("button", has_text="人工关闭").count() == 1
            page.screenshot(path=str(screenshot_incident), full_page=True)

            page.once("dialog", lambda dialog: dialog.accept("browser e2e ack note"))
            actions_box.locator("button", has_text="确认告警").click()
            page.wait_for_function(
                "document.querySelector('#timeline').textContent.includes('alert_acknowledged')",
                timeout=10000,
            )
            page.once("dialog", lambda dialog: dialog.accept("browser e2e manual close note"))
            page.locator("#incident-actions button", has_text="人工关闭").click()
            page.wait_for_function(
                "document.querySelector('#detail-title').textContent.includes('CLOSED')"
                " && document.querySelector('#timeline').textContent.includes('incident_closed_manually')",
                timeout=10000,
            )
            assert page.locator("#incident-actions button", has_text="确认告警").count() == 0
            assert page.locator("#incident-actions button", has_text="人工关闭").count() == 0
            assert "browser e2e manual close note" in page.locator("#resolution").inner_text()
            assert not console_errors, console_errors

            with httpx.Client(base_url=base, timeout=10, trust_env=False) as client:
                final_incident = client.get(
                    f"/api/v1/incidents/{incident_id}", headers=headers
                ).json()
                timeline = client.get(
                    f"/api/v1/incidents/{incident_id}/timeline", headers=headers
                ).json()["events"]
            assert final_incident["status"] == "CLOSED"
            assert final_incident["resolution"]["manual_close"] is True
            assert final_incident["resolution"]["operator"] == "ui-operator"
            assert final_incident["resolution"]["note"] == "browser e2e manual close note"
            event_types = [item["event_type"] for item in timeline]
            assert "alert_acknowledged" in event_types
            assert "incident_closed_manually" in event_types
            assert any(
                item["event_type"] == "alert_acknowledged"
                and item["operator"] == "ui-operator"
                for item in timeline
            )
            context.close()

            admin_context = browser.new_context()
            admin_page = admin_context.new_page()
            admin_errors: list[str] = []
            admin_page.on(
                "console",
                lambda message: admin_errors.append(message.text)
                if message.type == "error"
                else None,
            )
            admin_page.goto(base + "/dashboard/")
            admin_page.wait_for_load_state("networkidle")
            admin_page.fill("#api-token", admin_token)
            admin_page.click("#save-token")
            admin_page.wait_for_function(
                "!document.querySelector('#user-admin-panel').classList.contains('hidden')"
                " && document.querySelectorAll('#user-rows tr').length >= 2",
                timeout=10000,
            )
            assert "ui-operator" in admin_page.locator("#user-rows").inner_text()
            admin_page.fill("#user-username", "ui-scoped")
            admin_page.fill("#user-display-name", "UI Scoped")
            admin_page.select_option("#user-role", "viewer")
            admin_page.fill("#user-machine-scope", "ui-host")
            admin_page.click("#user-create-form button[type=submit]")
            admin_page.wait_for_function(
                "document.querySelector('#user-admin-message').textContent.includes('用户已创建')"
                " && document.querySelector('#user-rows tr[data-username=\"ui-scoped\"]') !== null",
                timeout=10000,
            )
            scoped_row = admin_page.locator('#user-rows tr[data-username="ui-scoped"]')
            assert scoped_row.locator(".user-scope").input_value() == "ui-host"
            assert scoped_row.locator(".user-display-name").input_value() == "UI Scoped"
            scoped_row.locator(".user-display-name").fill("UI Scoped Renamed")
            scoped_row.locator(".user-role").select_option("operator")
            scoped_row.locator(".user-scope").fill("ui-host, lab")
            scoped_row.locator(".user-save").click()
            admin_page.wait_for_function(
                "document.querySelector('#user-admin-message').textContent.includes('用户已更新: ui-scoped')",
                timeout=10000,
            )
            scoped_row = admin_page.locator('#user-rows tr[data-username="ui-scoped"]')
            scoped_row.locator(".user-token-create").click()
            admin_page.wait_for_function(
                "!document.querySelector('#user-token-create-panel').classList.contains('hidden')"
                " && document.querySelector('#user-token-create-title').textContent.includes('ui-scoped')",
                timeout=10000,
            )
            admin_page.fill("#token-label", "browser invite")
            admin_page.fill("#token-expires", "2099-12-31T23:59")
            admin_page.click("#user-token-create-form button[type=submit]")
            admin_page.wait_for_function(
                "!document.querySelector('#user-token-panel').classList.contains('hidden')"
                " && document.querySelector('#user-token-value').textContent.length > 20",
                timeout=10000,
            )
            scoped_token = admin_page.locator("#user-token-value").inner_text()
            scoped_headers = {"Authorization": f"Bearer {scoped_token}"}
            with httpx.Client(base_url=base, timeout=10, trust_env=False) as check_client:
                whoami = check_client.get("/api/v1/auth/whoami", headers=scoped_headers)
                assert whoami.status_code == 200, whoami.text
                whoami_body = whoami.json()
                assert whoami_body["username"] == "ui-scoped"
                assert whoami_body["role"] == "operator"
                assert whoami_body["machine_scope"] == ["ui-host", "lab"]
                scoped_machines = check_client.get(
                    "/api/v1/machines", headers=scoped_headers
                ).json()
                assert [item["machine_id"] for item in scoped_machines["items"]] == ["ui-host"]
                assert check_client.get(
                    "/api/v1/machines/not-in-scope", headers=scoped_headers
                ).status_code == 403
                scoped_incidents = check_client.get(
                    "/api/v1/incidents", headers=scoped_headers
                ).json()
                assert scoped_incidents["total"] == 1
            admin_page.click("#dismiss-token")
            admin_page.wait_for_function(
                "document.querySelector('#user-token-panel').classList.contains('hidden')"
                " && document.querySelector('#user-token-value').textContent === ''",
                timeout=10000,
            )
            scoped_row = admin_page.locator('#user-rows tr[data-username="ui-scoped"]')
            scoped_row.locator(".user-token-manage").click()
            admin_page.wait_for_function(
                "!document.querySelector('#user-token-list-panel').classList.contains('hidden')"
                " && document.querySelectorAll('#user-token-rows tr').length === 1",
                timeout=10000,
            )
            assert "browser invite" in admin_page.locator("#user-token-rows").inner_text()
            assert "2099" in admin_page.locator("#user-token-rows").inner_text()
            admin_page.wait_for_function(
                "document.querySelector('#platform-audit-rows').textContent.includes('token_created')",
                timeout=10000,
            )
            admin_page.once("dialog", lambda dialog: dialog.accept())
            admin_page.locator("#user-token-rows .token-revoke").click()
            admin_page.wait_for_function(
                "document.querySelector('#user-token-rows').textContent.includes('已吊销')",
                timeout=10000,
            )
            with httpx.Client(base_url=base, timeout=10, trust_env=False) as check_client:
                assert check_client.get(
                    "/api/v1/auth/whoami", headers=scoped_headers
                ).status_code == 401
                users = check_client.get(
                    "/api/v1/users", headers=headers
                ).json()["items"]
                scoped_user = next(item for item in users if item["username"] == "ui-scoped")
                assert scoped_user["role"] == "operator"
                assert scoped_user["active"] is True
                assert scoped_user["machine_scope"] == ["ui-host", "lab"]
                assert scoped_user["display_name"] == "UI Scoped Renamed"
            assert not admin_errors, admin_errors
            admin_page.screenshot(path=str(screenshot_users), full_page=True)
            admin_context.close()
            browser.close()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
