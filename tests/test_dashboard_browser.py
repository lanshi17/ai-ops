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
from urllib.parse import quote

import httpx
import pytest

from conftest import (
    AI_VALID_OUTPUT,
    TEST_ADMIN_PASSWORD,
    TEST_ADMIN_PASSWORD_HASH,
    TEST_ADMIN_USERNAME,
    TEST_API_TOKEN,
    transition,
)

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
        "AIOPS_ADMIN_USERNAME": TEST_ADMIN_USERNAME,
        "AIOPS_ADMIN_PASSWORD_HASH": TEST_ADMIN_PASSWORD_HASH,
        "AIOPS_ADMIN_DISPLAY_NAME": "UI Admin",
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
                "aiops.interfaces.http.main:app",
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
                and "status of 401 (Unauthorized)" not in message.text
                else None,
            )
            page.goto(base + "/dashboard/")
            page.wait_for_selector("#login-form")
            assert page.locator("#login-view").is_visible()
            assert page.locator("#api-token").count() == 0
            assert page.locator("#save-token").count() == 0
            assert page.locator("#user-token-panel").count() == 0

            page.fill("#login-username", TEST_ADMIN_USERNAME)
            page.fill("#login-password", "wrong-admin-password")
            page.click("#login-submit")
            page.wait_for_function(
                "document.querySelector('#login-message').textContent.includes('登录失败')",
                timeout=10000,
            )
            assert not any(
                cookie["name"] == "aiops_admin_session"
                for cookie in context.cookies()
            )

            page.fill("#login-password", TEST_ADMIN_PASSWORD)
            page.click("#login-submit")
            page.wait_for_url("**/dashboard/incidents/", timeout=15000)
            page.wait_for_function(
                "document.querySelector('#incidents-summary-message').textContent.includes('已更新')"
                " && document.querySelector('#incidents-chart-status').textContent.includes('RECEIVED')",
                timeout=10000,
            )
            cookies = context.cookies()
            session_cookie = next(
                cookie for cookie in cookies if cookie["name"] == "aiops_admin_session"
            )
            assert session_cookie["httpOnly"] is True
            assert session_cookie["sameSite"].lower() == "lax"
            storage = page.evaluate(
                "() => ({local: Object.keys(localStorage), session: Object.keys(sessionStorage)})"
            )
            assert storage == {"local": [], "session": []}
            assert page.locator("#machine-rows").count() == 0
            assert page.locator("#incident-rows").count() == 0
            assert page.locator('#nav-user-admin').is_visible()
            assert page.locator('a[data-nav="machines"]').is_visible()
            page.click("#incidents-detail-link")
            page.wait_for_url("**/dashboard/incidents/list/", timeout=10000)
            page.wait_for_function(
                "document.querySelector('#status-message').textContent.includes('共 1 条 Incident')"
                " && document.querySelectorAll('#incident-rows tr').length === 1",
                timeout=10000,
            )

            page.click('a[data-nav="overview"]')
            page.wait_for_url("**/dashboard/overview/", timeout=10000)
            page.wait_for_function(
                "document.querySelector('#overview-health-title').textContent.length > 0"
                " && document.querySelector('#agent-machine-rows').textContent.includes('ui-host')"
                " && document.querySelector('#overview-kpi-incidents-value').textContent === '1'",
                timeout=10000,
            )
            assert "RECEIVED" in page.locator("#overview-status-rows").inner_text()
            assert page.locator("#overview-trend .overview-trend-day").count() == 7
            agent_table_overflow = page.evaluate(
                "() => {"
                "const table = document.querySelector('.overview-agent-table');"
                "const wrap = table ? table.closest('.table-wrap') : null;"
                "return wrap ? wrap.scrollWidth - wrap.clientWidth : 0;"
                "}"
            )
            assert agent_table_overflow <= 1, agent_table_overflow
            overview_machine_href = page.locator("#agent-machine-rows a.row-link").first.get_attribute(
                "href"
            )
            assert "?from=" in overview_machine_href
            page.click('a[data-nav="machines"]')
            page.wait_for_url("**/dashboard/machines/", timeout=10000)
            page.wait_for_function(
                "document.querySelector('#machines-summary-message').textContent.includes('已更新')"
                " && document.querySelector('#machines-kpi-total-value').textContent !== '-'",
                timeout=10000,
            )
            assert page.locator("#machine-rows").count() == 0
            page.wait_for_function(
                "document.querySelectorAll('#machines-quick-list .machine-quick-card').length === 1"
                " && document.querySelector('#machines-quick-list').textContent.includes('ui-host')"
                " && document.querySelector('#machines-quick-list').textContent.includes('查看详情')",
                timeout=10000,
            )
            assert page.locator("#machines-top-detail-link").get_attribute("href") == "/dashboard/machines/list/"
            quick_card = page.locator("#machines-quick-list .machine-quick-card").first
            assert quick_card.get_attribute("href") == "/dashboard/machines/ui-host"
            page.fill("#machines-quick-search", "missing-machine")
            page.wait_for_function(
                "document.querySelector('#machines-quick-list').textContent.includes('没有匹配的机器')",
                timeout=10000,
            )
            assert "q=missing-machine" in page.url
            page.reload()
            page.wait_for_function(
                "document.querySelector('#machines-quick-search').value === 'missing-machine'"
                " && document.querySelector('#machines-quick-list').textContent.includes('没有匹配的机器')",
                timeout=10000,
            )
            page.click("#machines-quick-clear")
            page.wait_for_function(
                "document.querySelectorAll('#machines-quick-list .machine-quick-card').length === 1",
                timeout=10000,
            )
            page.check("#machines-quick-attention-only")
            page.wait_for_function(
                "document.querySelectorAll('#machines-quick-list .machine-quick-card').length === 1",
                timeout=10000,
            )
            assert "attention=1" in page.url
            page.uncheck("#machines-quick-attention-only")
            page.click("#machines-detail-link")
            page.wait_for_url("**/dashboard/machines/list/", timeout=10000)
            page.wait_for_function(
                "document.querySelectorAll('#machine-rows tr').length === 1"
                " && document.querySelector('#machine-rows').textContent.includes('ui-host')",
                timeout=10000,
            )
            machine_row_text = page.locator("#machine-rows tr").first.inner_text()
            assert "ui-host" in machine_row_text
            assert "runtime 异常(1)" in machine_row_text
            assert "secret 发现(1)" in machine_row_text
            detail_action = page.locator("#machine-rows tr .table-action-link").first
            assert detail_action.inner_text().strip() == "查看详情 →"
            assert detail_action.get_attribute("href") == "/dashboard/machines/ui-host"
            page.fill("#machine-filter-q", "missing-machine")
            page.click("#machine-list-filters button[type=submit]")
            page.wait_for_function(
                "document.querySelector('#machine-rows').textContent.includes('没有匹配的机器')",
                timeout=10000,
            )
            assert "q=missing-machine" in page.url
            page.click("#machine-filter-clear")
            page.wait_for_function(
                "document.querySelectorAll('#machine-rows tr').length === 1"
                " && document.querySelector('#machine-rows').textContent.includes('ui-host')",
                timeout=10000,
            )
            assert "q=missing-machine" not in page.url
            page.select_option("#machine-filter-status", "online")
            page.fill("#machine-filter-environment", "test")
            page.click("#machine-list-filters button[type=submit]")
            page.wait_for_function(
                "window.location.search.includes('status=online')"
                " && window.location.search.includes('environment=test')",
                timeout=10000,
            )
            filtered_action = page.locator("#machine-rows tr .table-action-link").first
            assert "?from=" in filtered_action.get_attribute("href")
            page.click("#machine-filter-clear")
            page.wait_for_function(
                "window.location.search === '' && document.querySelectorAll('#machine-rows tr').length === 1",
                timeout=10000,
            )
            page.locator("#machine-rows tr a.row-link").first.click()
            page.wait_for_url("**/dashboard/machines/ui-host", timeout=10000)
            page.wait_for_function(
                "document.querySelector('#machine-detail-title').textContent.includes('ui-host')"
                " && document.querySelector('#machine-detail-summary').textContent.includes('UI Host')"
                " && !document.querySelector('.machine-section[data-machine-section=\"overview\"]').classList.contains('hidden')",
                timeout=10000,
            )
            assert page.locator(".section-link[data-machine-section=\"overview\"]").get_attribute("aria-current") == "page"
            assert "UI Host" in page.locator("#machine-detail-caption").inner_text()
            assert "Runtime 未覆盖 1 条" in page.locator("#machine-attention-summary").inner_text()
            assert page.locator("#machine-section-cards .machine-section-card").count() == 7
            assert page.locator(
                "#machine-section-cards .machine-section-card[data-section-card=\"scripts\"]"
            ).get_attribute("href") == "/dashboard/machines/ui-host/scripts"
            assert page.locator('a.back-link[href="/dashboard/machines/list/"]').count() == 1
            assert page.locator('#machine-detail-nav .section-link[data-machine-section="scripts"] .section-link-count').inner_text() == "3"
            page.evaluate("() => window.scrollTo(0, 320)")
            page.wait_for_timeout(250)
            page.reload()
            page.wait_for_function(
                "document.querySelector('#machine-detail-title').textContent.includes('ui-host')"
                " && document.querySelectorAll('#machine-section-cards .machine-section-card').length === 7",
                timeout=10000,
            )
            page.wait_for_timeout(250)
            restored_scroll = page.evaluate("() => window.scrollY")
            assert 280 <= restored_scroll <= 380, restored_scroll

            page.locator(".section-link[data-machine-section=\"scripts\"]").click()
            page.wait_for_url("**/dashboard/machines/ui-host/scripts", timeout=10000)
            page.wait_for_function(
                "document.querySelectorAll('#machine-script-rows tr').length === 3",
                timeout=10000,
            )
            page.locator("#machine-filter-status").fill("ignored")
            page.locator("#machine-script-filters button[type=submit]").click()
            page.wait_for_function(
                "document.querySelectorAll('#machine-script-rows tr').length === 1"
                " && document.querySelector('#machine-script-rows').textContent.includes('/home/ops/b.py')",
                timeout=10000,
            )
            page.click("#machine-filter-clear")
            page.wait_for_function(
                "document.querySelectorAll('#machine-script-rows tr').length === 3"
                " && document.querySelector('#machine-filter-status').value === ''",
                timeout=10000,
            )

            page.locator(".section-link[data-machine-section=\"runtime\"]").click()
            page.wait_for_url("**/dashboard/machines/ui-host/runtime", timeout=10000)
            page.wait_for_function(
                "document.querySelector('#machine-runtime-findings').textContent.includes('/home/ops/missing.sh')",
                timeout=10000,
            )
            assert "共 1 条未覆盖引用" in page.locator("#machine-runtime-total").inner_text()

            page.locator(".section-link[data-machine-section=\"secrets\"]").click()
            page.wait_for_url("**/dashboard/machines/ui-host/secrets", timeout=10000)
            page.wait_for_function(
                "document.querySelector('#machine-secret-findings').textContent.includes('/home/ops/c.sh')",
                timeout=10000,
            )
            secret_text = page.locator("#machine-secret-findings").inner_text()
            assert "/home/ops/c.sh" in secret_text and "password" in secret_text
            assert "无扫描不可读文件" in page.locator("#machine-secret-unreadable-rows").inner_text()

            page.locator(".section-link[data-machine-section=\"notes\"]").click()
            page.wait_for_url("**/dashboard/machines/ui-host/notes", timeout=10000)
            page.wait_for_function(
                "document.querySelector('#machine-unreadable-rows').textContent.includes('/usr/local/bin/send_sms.py')"
                " && document.querySelector('#machine-duplicate-groups-rows').textContent.includes('/home/ops/c.sh')",
                timeout=10000,
            )
            assert "root_owned_dependency" in page.locator("#machine-unreadable-rows").inner_text()
            assert "/home/ops/c.sh" in page.locator("#machine-duplicate-groups-rows").inner_text()

            page.locator(".section-link[data-machine-section=\"history\"]").click()
            page.wait_for_url("**/dashboard/machines/ui-host/history", timeout=10000)
            page.wait_for_function(
                "document.querySelector('#machine-history-rows').textContent.includes('scanned 3 / managed 1 / unmanaged 0')",
                timeout=10000,
            )
            assert page.locator("#machine-history-total").inner_text() == "共 1 条盘点上报历史"
            history_table = page.locator("#machine-history-rows").inner_text()
            assert "scanned 3 / managed 1 / unmanaged 0" in history_table
            assert "首次上报" in history_table
            assert page.locator("#machine-diff").inner_text() == "选择历史记录的“查看差异”显示快照对比"
            assert "Snapshot" in page.locator('.machine-section[data-machine-section="history"] thead').inner_text()
            page.locator("#machine-history-rows .machine-diff-button").click()
            page.wait_for_function(
                "document.querySelector('#machine-diff').textContent.includes('首次上报')",
                timeout=10000,
            )
            assert "diff_snapshot=" in page.url
            page.reload()
            page.wait_for_function(
                "window.location.search.includes('diff_snapshot=')"
                " && document.querySelector('#machine-history-rows').textContent.includes('首次上报')"
                " && document.querySelector('#machine-diff').textContent.includes('首次上报')",
                timeout=10000,
            )
            with httpx.Client(base_url=base, timeout=10, trust_env=False) as client:
                updated_report = {
                    **report,
                    "generated_at": "2026-12-22T13:10:00Z",
                    "counts": {
                        **report["counts"],
                        "scanned": 4,
                        "managed": 2,
                    },
                    "scripts": [
                        *report["scripts"],
                        {
                            "path": "/home/ops/d.sh",
                            "status": "managed",
                            "sha256": "e" * 64,
                            "duplicate_count": 0,
                        },
                    ],
                }
                updated_upload = client.post(
                    "/api/v1/machines/ui-host/inventory",
                    json=updated_report,
                    headers=headers,
                )
                assert updated_upload.status_code == 200, updated_upload.text
            page.evaluate("() => window.AIOPS_PAGE_REFRESH()")
            page.wait_for_function(
                "document.querySelector('#machine-history-total').textContent.includes('共 2 条')"
                " && document.querySelector('#machine-history-rows').textContent.includes('scanned 4 / managed 2')",
                timeout=10000,
            )
            page.locator("#machine-history-rows tr").filter(
                has_text="scanned 4 / managed 2"
            ).locator(".machine-diff-button").click()
            page.wait_for_function(
                "document.querySelector('#machine-diff').textContent.includes('新增脚本')"
                " && document.querySelector('#machine-diff').textContent.includes('/home/ops/d.sh')"
                " && document.querySelector('#machine-diff').textContent.includes('计数变化')",
                timeout=10000,
            )
            page.screenshot(path=str(screenshot_machine), full_page=True)

            page.locator(".section-link[data-machine-section=\"actions\"]").click()
            page.wait_for_url("**/dashboard/machines/ui-host/actions", timeout=10000)
            page.wait_for_function(
                "document.querySelectorAll('#machine-action-rows tr').length === 1",
                timeout=10000,
            )
            action_table = page.locator("#machine-action-rows").inner_text()
            assert "test.echo" in action_table and "否" in action_table

            page.click('a[data-nav="incidents"]')
            page.wait_for_url("**/dashboard/incidents/", timeout=10000)
            page.wait_for_function(
                "document.querySelector('#incidents-summary-message').textContent.includes('已更新')",
                timeout=10000,
            )
            page.click("#incidents-detail-link")
            page.wait_for_url("**/dashboard/incidents/list/", timeout=10000)
            page.wait_for_function(
                "document.querySelectorAll('#incident-rows tr').length === 1",
                timeout=10000,
            )
            page.goto(base + "/dashboard/incidents/list/?machine_id=ui-host")
            page.wait_for_function(
                "document.querySelector('#filter-machine').value === 'ui-host'"
                " && document.querySelectorAll('#incident-rows tr').length === 1",
                timeout=10000,
            )
            assert "machine_id=ui-host" in page.url
            page.reload()
            page.wait_for_function(
                "document.querySelector('#filter-machine').value === 'ui-host'"
                " && document.querySelectorAll('#incident-rows tr').length === 1",
                timeout=10000,
            )
            assert "machine_id=ui-host" in page.url
            page.select_option("#filter-machine", "")
            page.click("#filters button[type=submit]")
            page.wait_for_function(
                "!window.location.search.includes('machine_id')"
                " && document.querySelectorAll('#incident-rows tr').length === 1",
                timeout=10000,
            )
            page.fill("#filter-service", "script-management")
            page.click("#filters button[type=submit]")
            page.wait_for_function(
                "window.location.search.includes('service=script-management')"
                " && document.querySelectorAll('#incident-rows tr').length === 1",
                timeout=10000,
            )
            page.reload()
            page.wait_for_function(
                "document.querySelector('#filter-service').value === 'script-management'"
                " && document.querySelectorAll('#incident-rows tr').length === 1",
                timeout=10000,
            )
            page.locator("#incident-rows tr a.row-link").first.click()
            page.wait_for_url(f"**/dashboard/incidents/{incident_id}*", timeout=10000)
            incident_back = page.locator("nav.page-toolbar a.back-link")
            assert "返回故障事件列表" in incident_back.inner_text()
            assert "/dashboard/incidents/list/" in incident_back.get_attribute("href")
            assert "service=script-management" in incident_back.get_attribute("href")
            incident_back.click()
            page.wait_for_url("**/dashboard/incidents/list/**", timeout=10000)
            page.wait_for_function(
                "document.querySelector('#filter-service').value === 'script-management'"
                " && document.querySelectorAll('#incident-rows tr').length === 1"
                " && !window.location.search.includes('_scroll')",
                timeout=10000,
            )
            page.locator("#incident-rows tr a.row-link").first.click()
            page.wait_for_url(f"**/dashboard/incidents/{incident_id}*", timeout=10000)
            page.wait_for_function(
                "document.querySelector('#detail-status-badge').textContent.includes('RECEIVED')"
                " && document.querySelector('#alert-payload').textContent.includes('ScriptRuntimeReferenceUncovered')"
                " && !document.querySelector('#ack-form').closest('#action-forms').classList.contains('hidden')",
                timeout=10000,
            )
            alert_text = page.locator("#alert-payload").inner_text()
            assert "/home/ops/missing.sh" in alert_text and "missing_path" in alert_text
            assert page.locator("#ack-form").is_visible()
            assert page.locator("#close-form").is_visible()
            assert page.locator("#incident-actions a.button-link").count() == 1
            page.screenshot(path=str(screenshot_incident), full_page=True)

            page.fill(
                "#guidance-note",
                "先检查 payments 服务状态和最近日志，不要重启数据库。",
            )
            page.click("#guidance-form button[type=submit]")
            page.wait_for_function(
                "document.querySelector('#detail-status-badge').textContent.includes('AI_ANALYZING')"
                " && document.querySelector('#timeline').textContent.includes('operator_guidance')"
                " && document.querySelector('#current-guidance').textContent.includes('先检查 payments 服务状态')",
                timeout=10000,
            )
            assert "已交给 dsh-pi" in page.locator("#detail-message").inner_text()

            page.fill("#ack-note", "browser e2e ack note")
            page.click("#ack-form button[type=submit]")
            page.wait_for_function(
                "document.querySelector('#timeline').textContent.includes('alert_acknowledged')",
                timeout=10000,
            )
            page.fill("#close-note", "browser e2e manual close note")
            page.click("#close-form button[type=submit]")
            page.wait_for_function(
                "document.querySelector('#detail-status-badge').textContent.includes('CLOSED')"
                " && document.querySelector('#timeline').textContent.includes('incident_closed_manually')"
                " && document.querySelector('#action-forms').classList.contains('hidden')",
                timeout=10000,
            )
            assert "browser e2e manual close note" in page.locator("#resolution").inner_text()
            assert "终态" in page.locator("#handling-hint").inner_text()

            # Legacy notification hash link redirects to the specific detail page.
            page.goto(base + f"/dashboard/#incident/{incident_id}")
            page.wait_for_url(f"**/dashboard/incidents/{incident_id}", timeout=10000)
            page.wait_for_function(
                "document.querySelector('#detail-status-badge').textContent.includes('CLOSED')"
                " && document.querySelector('#alert-payload').textContent.includes('missing_path')",
                timeout=10000,
            )
            assert page.locator('a.back-link').get_attribute("href") == "/dashboard/incidents/"
            with page.expect_response(
                lambda response: "/dsh-pi/permission-requests" in response.url
                and "offset=20" in response.url
            ):
                page.goto(
                    base + f"/dashboard/incidents/{incident_id}?permission_offset=20"
                )
            page.wait_for_function(
                "window.location.search.includes('permission_offset=20')"
                " && document.querySelector('#detail-status-badge').textContent.includes('CLOSED')",
                timeout=10000,
            )
            network_from = "/dashboard/network-security/events/?severity=high"
            page.goto(
                base + f"/dashboard/incidents/{incident_id}?from=" + quote(network_from, safe="")
            )
            page.wait_for_function(
                "document.querySelector('#detail-status-badge').textContent.includes('CLOSED')",
                timeout=10000,
            )
            cross_back = page.locator("nav.page-toolbar a.back-link")
            assert "返回上一页" in cross_back.inner_text()
            assert "network-security/events" in cross_back.get_attribute("href")
            cross_back.click()
            page.wait_for_url("**/dashboard/network-security/events/**", timeout=10000)
            page.wait_for_function(
                "document.querySelector('#network-event-filter-severity').value === 'high'",
                timeout=10000,
            )

            page.goto(base + "/dashboard/users/")
            page.wait_for_function(
                "document.querySelector('#user-entry-panel') && "
                "!document.querySelector('#user-entry-panel').classList.contains('hidden') && "
                "document.querySelector('#users-kpi-total-value').textContent !== '-'",
                timeout=10000,
            )
            assert page.locator("#user-rows").count() == 0
            page.click("#users-manage-link")
            page.wait_for_url("**/dashboard/users/manage/", timeout=10000)
            page.wait_for_function(
                "document.querySelector('#user-admin-panel') && "
                "!document.querySelector('#user-admin-panel').classList.contains('hidden')"
                " && document.querySelectorAll('#user-rows tr').length >= 2"
                " && document.querySelector('#user-rows').textContent.includes('ui-operator')",
                timeout=10000,
            )
            page.fill("#user-username", "ui-scoped")
            page.fill("#user-display-name", "UI Scoped")
            page.select_option("#user-role", "viewer")
            page.fill("#user-machine-scope", "ui-host")
            page.click("#user-create-form button[type=submit]")
            page.wait_for_function(
                "document.querySelector('#user-admin-message').textContent.includes('用户已创建')"
                " && document.querySelector('#user-rows tr[data-username=\"ui-scoped\"]') !== null",
                timeout=10000,
            )
            scoped_row = page.locator('#user-rows tr[data-username="ui-scoped"]')
            assert scoped_row.locator(".user-scope").input_value() == "ui-host"
            assert scoped_row.locator(".user-display-name").input_value() == "UI Scoped"
            assert scoped_row.locator(".user-token-create").count() == 0
            operator_row = page.locator('#user-rows tr[data-username="ui-operator"]')
            operator_row.locator(".user-role").select_option("admin")
            page.evaluate("() => window.AIOPS_PAGE_REFRESH()")
            page.wait_for_function(
                "document.querySelector('#user-rows tr[data-username=\"ui-operator\"] .user-role').value === 'admin'",
                timeout=10000,
            )
            operator_row.locator(".user-role").select_option("operator")
            scoped_row.locator(".user-display-name").fill("UI Scoped Renamed")
            scoped_row.locator(".user-role").select_option("operator")
            scoped_row.locator(".user-scope").fill("ui-host, lab")
            scoped_row.locator(".user-save").click()
            page.wait_for_function(
                "document.querySelector('#user-admin-message').textContent.includes('用户已更新: ui-scoped')"
                " && document.querySelector('#platform-audit-rows').textContent.includes('user_updated')",
                timeout=10000,
            )
            scoped_row = page.locator('#user-rows tr[data-username="ui-scoped"]')
            assert scoped_row.locator(".user-display-name").input_value() == "UI Scoped Renamed"
            page.wait_for_function(
                "document.querySelector('#platform-audit-rows').textContent.includes('admin_login')"
                " && document.querySelector('#platform-audit-rows').textContent.includes('user_created')",
                timeout=10000,
            )
            page.screenshot(path=str(screenshot_users), full_page=True)

            page.goto(base + "/dashboard/audit/")
            page.wait_for_function(
                "document.querySelector('#audit-summary-message').textContent.includes('已更新')"
                " && document.querySelector('#audit-chart-stage').textContent.length > 0",
                timeout=10000,
            )
            assert page.locator("#audit-rows").count() == 0
            page.click("#audit-events-link")
            page.wait_for_url("**/dashboard/audit/events/", timeout=10000)
            page.wait_for_function(
                "document.querySelector('#audit-rows') && "
                "document.querySelector('#audit-message').textContent.length > 0",
                timeout=10000,
            )
            page.fill("#audit-incident", incident_id)
            page.click("#audit-form button[type=submit]")
            page.wait_for_function(
                "window.location.search.includes('incident_id=" + incident_id + "')"
                " && document.querySelector('#audit-rows').textContent.includes('incident_closed_manually')",
                timeout=10000,
            )
            page.reload()
            page.wait_for_function(
                "document.querySelector('#audit-incident').value === '" + incident_id + "'"
                " && document.querySelector('#audit-rows').textContent.includes('incident_closed_manually')",
                timeout=10000,
            )

            with httpx.Client(base_url=base, timeout=10, trust_env=False) as client:
                final_incident = client.get(
                    f"/api/v1/incidents/{incident_id}", headers=headers
                ).json()
                timeline = client.get(
                    f"/api/v1/incidents/{incident_id}/timeline", headers=headers
                ).json()["events"]
                users = client.get("/api/v1/users", headers=headers).json()["items"]
                scoped_user = next(
                    item for item in users if item["username"] == "ui-scoped"
                )
                assert scoped_user["role"] == "operator"
                assert scoped_user["active"] is True
                assert scoped_user["machine_scope"] == ["ui-host", "lab"]
                assert scoped_user["display_name"] == "UI Scoped Renamed"
                scoped_token_response = client.post(
                    f"/api/v1/users/{scoped_user['user_id']}/tokens",
                    json={"label": "browser-api-scope"},
                    headers=headers,
                )
                assert scoped_token_response.status_code == 200
                scoped_token = scoped_token_response.json()["token"]
            assert final_incident["status"] == "CLOSED"
            assert final_incident["resolution"]["manual_close"] is True
            assert final_incident["resolution"]["operator"] == TEST_ADMIN_USERNAME
            assert final_incident["resolution"]["note"] == "browser e2e manual close note"
            event_types = [item["event_type"] for item in timeline]
            assert "alert_acknowledged" in event_types
            assert "incident_closed_manually" in event_types
            assert any(
                item["event_type"] == "alert_acknowledged"
                and item["operator"] == TEST_ADMIN_USERNAME
                for item in timeline
            )
            with httpx.Client(base_url=base, timeout=10, trust_env=False) as client:
                scoped_headers = {"Authorization": f"Bearer {scoped_token}"}
                whoami = client.get("/api/v1/auth/whoami", headers=scoped_headers)
                assert whoami.status_code == 200, whoami.text
                assert whoami.json()["role"] == "operator"
                assert whoami.json()["machine_scope"] == ["ui-host", "lab"]
                scoped_machines = client.get(
                    "/api/v1/machines", headers=scoped_headers
                ).json()
                assert [item["machine_id"] for item in scoped_machines["items"]] == ["ui-host"]

            long_machine_id = "m" + "a" * 63
            long_path = "/srv/" + "/".join(["long-segment"] * 12) + "/maintenance.sh"
            with httpx.Client(base_url=base, timeout=10, trust_env=False) as client:
                long_machine = client.post(
                    "/api/v1/machines",
                    json={
                        "machine_id": long_machine_id,
                        "name": "Long Host " + "Name " * 12,
                        "address": "long-host.example.invalid",
                        "transport": "ssh",
                        "environment": "prod-" + "x" * 40,
                        "tags": ["long-id"],
                    },
                    headers=headers,
                )
                assert long_machine.status_code == 200, long_machine.text
                long_inventory = client.post(
                    f"/api/v1/machines/{long_machine_id}/inventory",
                    json={
                        "schema_version": 1,
                        "machine_id": long_machine_id,
                        "generated_at": "2026-12-22T14:00:00Z",
                        "manifest": None,
                        "policy": None,
                        "policy_rule_count": 0,
                        "roots": [],
                        "counts": {"scanned": 1, "managed": 1},
                        "policy_categories": {},
                        "unreadable_policy_categories": {},
                        "manifest_scripts": [],
                        "duplicate_groups": [],
                        "scripts": [
                            {
                                "path": long_path,
                                "status": "managed",
                                "sha256": "f" * 64,
                                "duplicate_count": 0,
                            }
                        ],
                        "unreadable": [],
                        "action_catalog": [],
                        "ok": True,
                        "inventory_ok": True,
                        "runtime_ok": True,
                        "runtime_bindings": {
                            "schema_version": 1,
                            "generated_at": "2026-12-22T14:00:00Z",
                            "inventory": f"machine:{long_machine_id}",
                            "references_count": 0,
                            "classification_counts": {},
                            "uncovered_references": [],
                            "references": [],
                            "ok": True,
                        },
                        "secret_ok": None,
                        "secret_scan": None,
                    },
                    headers=headers,
                )
                assert long_inventory.status_code == 200, long_inventory.text

            page.set_viewport_size({"width": 720, "height": 900})
            page.goto(base + "/dashboard/machines/")
            page.wait_for_function(
                "document.querySelector('#machines-summary-message').textContent.includes('已更新')"
                " && document.querySelectorAll('#machines-quick-list .machine-quick-card').length === 2",
                timeout=10000,
            )
            assert page.evaluate(
                "() => document.documentElement.scrollWidth - window.innerWidth"
            ) <= 1
            page.goto(base + "/dashboard/machines/list/?q=" + long_machine_id)
            page.wait_for_function(
                "document.querySelectorAll('#machine-rows tr').length === 1"
                " && document.querySelector('#machine-rows').textContent.includes('" + long_machine_id + "')",
                timeout=10000,
            )
            assert page.evaluate(
                "() => document.documentElement.scrollWidth - window.innerWidth"
            ) <= 1
            page.goto(base + "/dashboard/machines/" + long_machine_id)
            page.wait_for_function(
                "document.querySelector('#machine-detail-title').textContent.includes('" + long_machine_id + "')"
                " && document.querySelectorAll('#machine-section-cards .machine-section-card').length === 7",
                timeout=10000,
            )
            assert page.evaluate(
                "() => document.documentElement.scrollWidth - window.innerWidth"
            ) <= 1
            page.locator(".section-link[data-machine-section=\"scripts\"]").click()
            page.wait_for_function(
                "document.querySelector('#machine-script-rows').textContent.includes('" + long_path + "')",
                timeout=10000,
            )
            assert page.evaluate(
                "() => document.documentElement.scrollWidth - window.innerWidth"
            ) <= 1
            page.set_viewport_size({"width": 320, "height": 700})
            page.wait_for_timeout(150)
            assert page.evaluate(
                "() => document.documentElement.scrollWidth - window.innerWidth"
            ) <= 1
            page.set_viewport_size({"width": 1280, "height": 900})

            paged_scripts = [
                {
                    "path": f"/srv/paged/script-{index:02d}.sh",
                    "status": "ignored",
                    "policy_category": "security_blocked",
                    "policy_reason": "hardcoded credential",
                    "sha256": f"{index:064x}",
                    "duplicate_count": 0,
                }
                for index in range(30)
            ]
            with httpx.Client(base_url=base, timeout=10, trust_env=False) as client:
                paged_machine = client.post(
                    "/api/v1/machines",
                    json={
                        "machine_id": "paged-host",
                        "name": "Paged Host",
                        "address": "paged-host.example.invalid",
                        "transport": "ssh",
                        "environment": "test",
                        "tags": ["browser", "paged"],
                    },
                    headers=headers,
                )
                assert paged_machine.status_code == 200, paged_machine.text
                paged_inventory = client.post(
                    "/api/v1/machines/paged-host/inventory",
                    json={
                        "schema_version": 1,
                        "machine_id": "paged-host",
                        "generated_at": "2026-12-22T15:00:00Z",
                        "manifest": None,
                        "policy": None,
                        "policy_rule_count": 0,
                        "roots": [],
                        "counts": {"scanned": 30, "managed": 0, "ignored": 30},
                        "policy_categories": {"security_blocked": 30},
                        "unreadable_policy_categories": {},
                        "manifest_scripts": [],
                        "duplicate_groups": [],
                        "scripts": paged_scripts,
                        "unreadable": [],
                        "action_catalog": [],
                        "ok": True,
                        "inventory_ok": True,
                        "runtime_ok": True,
                        "runtime_bindings": {
                            "schema_version": 1,
                            "generated_at": "2026-12-22T15:00:00Z",
                            "inventory": "machine:paged-host",
                            "references_count": 0,
                            "classification_counts": {},
                            "uncovered_references": [],
                            "references": [],
                            "ok": True,
                        },
                        "secret_ok": None,
                        "secret_scan": None,
                    },
                    headers=headers,
                )
                assert paged_inventory.status_code == 200, paged_inventory.text

            page.goto(base + "/dashboard/machines/paged-host/scripts")
            page.wait_for_function(
                "document.querySelectorAll('#machine-script-rows tr').length === 25"
                " && document.querySelector('#machine-script-total').textContent.includes('共 30 条脚本，显示第 1 - 25 条')",
                timeout=10000,
            )
            assert "scripts_offset" not in page.url
            page.locator("#machine-script-pagination button").filter(has_text="下一页").click()
            page.wait_for_function(
                "window.location.search.includes('scripts_offset=25')"
                " && document.querySelectorAll('#machine-script-rows tr').length === 5"
                " && document.querySelector('#machine-script-total').textContent.includes('显示第 26 - 30 条')",
                timeout=10000,
            )
            page.reload()
            page.wait_for_function(
                "window.location.search.includes('scripts_offset=25')"
                " && document.querySelectorAll('#machine-script-rows tr').length === 5"
                " && document.querySelector('#machine-script-total').textContent.includes('显示第 26 - 30 条')",
                timeout=10000,
            )
            page.locator("#machine-script-pagination button").filter(has_text="上一页").click()
            page.wait_for_function(
                "!window.location.search.includes('scripts_offset')"
                " && document.querySelectorAll('#machine-script-rows tr').length === 25",
                timeout=10000,
            )

            page.fill("#machine-filter-status", "ignored")
            page.fill("#machine-filter-category", "security_blocked")
            page.fill("#machine-filter-q", "script-2")
            page.click("#machine-script-filters button[type=submit]")
            page.wait_for_function(
                "window.location.search.includes('scripts_status=ignored')"
                " && window.location.search.includes('scripts_category=security_blocked')"
                " && window.location.search.includes('scripts_q=script-2')"
                " && document.querySelectorAll('#machine-script-rows tr').length === 10",
                timeout=10000,
            )
            page.reload()
            page.wait_for_function(
                "document.querySelector('#machine-filter-status').value === 'ignored'"
                " && document.querySelector('#machine-filter-category').value === 'security_blocked'"
                " && document.querySelector('#machine-filter-q').value === 'script-2'"
                " && document.querySelectorAll('#machine-script-rows tr').length === 10",
                timeout=10000,
            )
            page.click("#machine-filter-clear")
            page.wait_for_function(
                "document.querySelector('#machine-filter-status').value === ''"
                " && document.querySelector('#machine-filter-category').value === ''"
                " && document.querySelector('#machine-filter-q').value === ''"
                " && !window.location.search.includes('scripts_')"
                " && document.querySelectorAll('#machine-script-rows tr').length === 25",
                timeout=10000,
            )

            page.fill("#machine-filter-status", "ignored")
            page.click("#machine-script-filters button[type=submit]")
            page.wait_for_function(
                "window.location.search.includes('scripts_status=ignored')"
                " && !window.location.search.includes('scripts_offset')"
                " && document.querySelectorAll('#machine-script-rows tr').length === 25",
                timeout=10000,
            )
            page.locator("#machine-script-pagination button").filter(has_text="下一页").click()
            page.wait_for_function(
                "window.location.search.includes('scripts_status=ignored')"
                " && window.location.search.includes('scripts_offset=25')"
                " && document.querySelectorAll('#machine-script-rows tr').length === 5",
                timeout=10000,
            )
            page.reload()
            page.wait_for_function(
                "document.querySelector('#machine-filter-status').value === 'ignored'"
                " && window.location.search.includes('scripts_offset=25')"
                " && document.querySelectorAll('#machine-script-rows tr').length === 5",
                timeout=10000,
            )
            page.locator('.section-link[data-machine-section="runtime"]').click()
            page.wait_for_url("**/dashboard/machines/paged-host/runtime*", timeout=10000)
            page.wait_for_function(
                "window.location.search.includes('scripts_status=ignored')"
                " && window.location.search.includes('scripts_offset=25')",
                timeout=10000,
            )
            page.locator('.section-link[data-machine-section="scripts"]').click()
            page.wait_for_url("**/dashboard/machines/paged-host/scripts*", timeout=10000)
            page.wait_for_function(
                "document.querySelector('#machine-filter-status').value === 'ignored'"
                " && window.location.search.includes('scripts_offset=25')"
                " && document.querySelectorAll('#machine-script-rows tr').length === 5",
                timeout=10000,
            )

            page.goto(base + "/dashboard/machines/list/?q=paged-host")
            page.wait_for_function(
                "document.querySelectorAll('#machine-rows tr').length === 1"
                " && document.querySelector('#machine-rows').textContent.includes('paged-host')",
                timeout=10000,
            )
            page.locator("#machine-rows tr .table-action-link").first.click()
            page.wait_for_url("**/dashboard/machines/paged-host?from=*", timeout=10000)
            page.locator('.section-link[data-machine-section="scripts"]').click()
            page.wait_for_url("**/dashboard/machines/paged-host/scripts?from=*", timeout=10000)
            page.fill("#machine-filter-status", "ignored")
            page.click("#machine-script-filters button[type=submit]")
            page.wait_for_function(
                "window.location.search.includes('scripts_status=ignored')"
                " && window.location.search.includes('from=')"
                " && document.querySelectorAll('#machine-script-rows tr').length === 25",
                timeout=10000,
            )
            page.reload()
            page.wait_for_function(
                "document.querySelector('#machine-filter-status').value === 'ignored'"
                " && window.location.search.includes('from=')",
                timeout=10000,
            )
            detail_back = page.locator(
                'nav.page-toolbar a.back-link[href^="/dashboard/machines/list/"]'
            )
            assert "/dashboard/machines/list/" in detail_back.get_attribute("href")
            assert "q=paged-host" in detail_back.get_attribute("href")
            detail_back.click()
            page.wait_for_url("**/dashboard/machines/list/**", timeout=10000)
            page.wait_for_function(
                "window.location.search.includes('q=paged-host')"
                " && document.querySelector('#machine-filter-q').value === 'paged-host'"
                " && document.querySelectorAll('#machine-rows tr').length === 1",
                timeout=10000,
            )

            with page.expect_request(
                lambda request: "/api/v1/machines/ui-host/resources" in request.url
                and "offset=20" in request.url
            ):
                page.goto(
                    base + "/dashboard/machines/ui-host/resources?resources_offset=20"
                )
            page.wait_for_function(
                "document.querySelector('#machine-detail-title').textContent.includes('ui-host')"
                " && window.location.search.includes('resources_offset=20')",
                timeout=10000,
            )
            section_cases = [
                ("runtime", {"runtime_offset": "20"}),
                ("secrets", {"secrets_offset": "20", "secret_unreadable_offset": "40"}),
                ("notes", {"notes_offset": "20", "duplicates_offset": "40"}),
                ("history", {"history_offset": "20"}),
                ("actions", {"actions_offset": "20"}),
            ]
            for section, params in section_cases:
                query = "&".join(
                    f"{key}={value}" for key, value in params.items()
                )
                page.goto(base + f"/dashboard/machines/ui-host/{section}?{query}")
                page.wait_for_function(
                    "document.querySelector('#machine-detail-title').textContent.includes('ui-host')",
                    timeout=10000,
                )
                retained = page.evaluate("() => window.location.search")
                assert query in retained, (section, retained)

            page.goto(base + "/dashboard/network-security/")
            page.wait_for_function(
                "document.querySelector('#network-security-message').textContent.includes('已刷新')",
                timeout=10000,
            )
            with page.expect_response(
                lambda response: "/api/v1/network-security/overview" in response.url
                and response.status == 200
            ):
                page.click("#refresh-network-overview")
            page.goto(base + "/dashboard/network-security/events/")
            page.wait_for_function(
                "document.querySelector('#network-event-rows') !== null"
                " && document.querySelector('#network-security-message').textContent.length > 0",
                timeout=10000,
            )
            page.select_option("#network-event-filter-severity", "high")
            page.click("#network-event-filters button[type=submit]")
            page.wait_for_function(
                "window.location.search.includes('severity=high')",
                timeout=10000,
            )
            page.reload()
            page.wait_for_function(
                "document.querySelector('#network-event-filter-severity').value === 'high'",
                timeout=10000,
            )
            with page.expect_response(
                lambda response: "/api/v1/network-security/attacks" in response.url
                and "offset=20" in response.url
            ):
                page.goto(
                    base + "/dashboard/network-security/events/?attack_offset=20"
                )
            page.wait_for_function(
                "window.location.search.includes('attack_offset=20')"
                " && document.querySelector('#network-security-message').textContent.includes('已刷新')",
                timeout=10000,
            )
            page.goto(base + "/dashboard/network-security/exposure/")
            page.wait_for_function(
                "document.querySelector('#network-finding-rows') !== null",
                timeout=10000,
            )
            page.select_option("#network-finding-filter-severity", "high")
            page.click("#network-finding-filters button[type=submit]")
            page.wait_for_function(
                "window.location.search.includes('severity=high')",
                timeout=10000,
            )
            page.reload()
            page.wait_for_function(
                "document.querySelector('#network-finding-filter-severity').value === 'high'",
                timeout=10000,
            )
            page.goto(
                base
                + "/dashboard/network-security/exposure/"
                + "?drift_machine=ui-host&detail_machine=ui-host"
            )
            page.wait_for_function(
                "window.location.search.includes('drift_machine=ui-host')"
                " && window.location.search.includes('detail_machine=ui-host')"
                " && document.querySelector('#network-drift').textContent !== '-'"
                " && document.querySelector('#network-exposure-detail').textContent !== '-'",
                timeout=10000,
            )

            page.click("#logout-button")
            page.wait_for_url("**/dashboard/", timeout=10000)
            page.wait_for_selector("#login-form")
            assert not any(
                cookie["name"] == "aiops_admin_session"
                for cookie in context.cookies()
            )
            # The notification link reported by the owner must survive logged-out login.
            page.goto(base + f"/dashboard/#incident/{incident_id}")
            page.wait_for_selector("#login-form")
            page.fill("#login-username", TEST_ADMIN_USERNAME)
            page.fill("#login-password", TEST_ADMIN_PASSWORD)
            page.click("#login-submit")
            page.wait_for_url(f"**/dashboard/incidents/{incident_id}", timeout=15000)
            page.wait_for_function(
                "document.querySelector('#detail-status-badge').textContent.includes('CLOSED')"
                " && document.querySelector('#alert-payload').textContent.includes('missing_path')",
                timeout=10000,
            )
            assert not console_errors, console_errors
            context.close()
            browser.close()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def test_dashboard_incident_handoff_approval_and_prompt_browser_flow(
    tmp_path, monkeypatch
):
    sync_api = pytest.importorskip("playwright.sync_api")
    monkeypatch.setenv("TMPDIR", str(tmp_path / "handoff-browser-tmp"))
    (tmp_path / "handoff-browser-tmp").mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "handoff-browser-tmp"))

    server_db = tmp_path / "handoff-browser.db"
    port = _free_port()
    base = f"http://127.0.0.1:{port}"
    log_path = tmp_path / "handoff-uvicorn.log"
    env = {
        **os.environ,
        "AIOPS_DATABASE_URL": f"sqlite:///{server_db}",
        "AIOPS_API_TOKEN": TEST_API_TOKEN,
        "AIOPS_ADMIN_USERNAME": TEST_ADMIN_USERNAME,
        "AIOPS_ADMIN_PASSWORD_HASH": TEST_ADMIN_PASSWORD_HASH,
        "AIOPS_ADMIN_DISPLAY_NAME": "UI Admin",
        "AIOPS_WEBHOOK_TOKEN": "",
        "AIOPS_CALLBACK_SECRET": "browser-test-callback-secret",
        "AIOPS_REPOSITORY_ROOT": str(REPO),
        "AIOPS_ACTION_STATE_DB": str(tmp_path / "handoff-action-state.db"),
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
                "aiops.interfaces.http.main:app",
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
            machine = client.post(
                "/api/v1/machines",
                json={
                    "machine_id": "ui-handoff",
                    "name": "UI Handoff Host",
                    "address": "127.0.0.1",
                    "transport": "local",
                    "environment": "test",
                },
                headers=headers,
            )
            assert machine.status_code == 200, machine.text
            incident = client.post(
                "/api/v1/incidents",
                json={
                    "source": "alertmanager",
                    "service": "payments",
                    "target": "ui-handoff",
                    "machine_id": "ui-handoff",
                    "severity": "high",
                    "fingerprint": "browser-handoff-1",
                    "alert": {
                        "alert_name": "HighErrorRate",
                        "message": "payments 5xx 持续升高",
                    },
                    "occurred_at": "2026-12-26T00:00:00Z",
                },
                headers=headers,
            )
            assert incident.status_code == 201, incident.text
            incident_id = incident.json()["incident_id"]
            transition(client, headers, incident_id, "REMEDIATING")
            transition(client, headers, incident_id, "AI_ANALYZING")
            first_output = dict(AI_VALID_OUTPUT)
            first_output.update(
                {
                    "incident_id": incident_id,
                    "diagnosis": "旧诊断：payments 服务异常，建议重启",
                    "recommendation": "重启 payments 服务并验证 active 状态",
                    "proposed_action": "service.restart",
                    "proposed_params": {"service": "payments"},
                    "risk_level": "medium",
                    "require_human": True,
                }
            )
            first_diagnosis = client.post(
                f"/api/v1/incidents/{incident_id}/ai-diagnosis",
                json=first_output,
                headers=headers,
            )
            assert first_diagnosis.status_code == 200, first_diagnosis.text
            assert first_diagnosis.json()["status"] == "AWAITING_HUMAN"
            first_approval_id = first_diagnosis.json()["approval"]["approval_id"]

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
                and "status of 401 (Unauthorized)" not in message.text
                else None,
            )
            page.goto(base + f"/dashboard/incidents/{incident_id}")
            page.wait_for_selector("#login-form")
            page.fill("#login-username", TEST_ADMIN_USERNAME)
            page.fill("#login-password", TEST_ADMIN_PASSWORD)
            page.click("#login-submit")
            page.wait_for_url(
                f"**/dashboard/incidents/{incident_id}", timeout=15000
            )
            page.wait_for_function(
                "document.querySelector('#detail-status-badge').textContent.includes('AWAITING_HUMAN')"
                " && document.querySelector('#diagnosis-readable').textContent.includes('旧诊断：payments 服务异常')"
                " && document.querySelector('#approvals .approval-approve') !== null",
                timeout=10000,
            )
            assert "批准" in page.locator("#detail-next-step").inner_text()
            assert "拒绝" in page.locator("#detail-next-step").inner_text()
            diagnosis_text = page.locator("#diagnosis-readable").inner_text()
            assert "重启 payments 服务并验证 active 状态" in diagnosis_text
            assert "风险等级" in diagnosis_text and "medium" in diagnosis_text
            approval_text = page.locator(
                f'.approval-card[data-approval-id="{first_approval_id}"]'
            ).inner_text()
            assert "service.restart" in approval_text
            assert "medium" in approval_text
            assert "批准" in approval_text and "拒绝" in approval_text
            order = page.evaluate(
                "() => {"
                "const byId=(id)=>document.getElementById(id);"
                "const before=(a,b)=>Boolean("
                "byId(a).compareDocumentPosition(byId(b)) & Node.DOCUMENT_POSITION_FOLLOWING);"
                "return {"
                "approvalsBeforeLogs: before('approvals','alert-payload'),"
                "diagnosisBeforeLogs: before('diagnosis-readable','alert-payload'),"
                "guidanceBeforeManual: before('guidance-form','close-form'),"
                "approvalsBeforeManual: before('approvals','close-form')"
                "};}"
            )
            assert all(order.values()), order
            impact_text = page.locator("#guidance-impact").inner_text()
            assert "替代" in impact_text and "不代表批准" in impact_text
            assert "service.restart" in impact_text and "superseded" in impact_text

            def assert_superseded_history():
                history_details = page.locator("#approval-history")
                if history_details.get_attribute("open") is None:
                    page.click("#approval-history-toggle")
                old_card = page.locator(
                    f'.approval-card[data-approval-id="{first_approval_id}"]'
                )
                old_text = old_card.inner_text()
                assert "superseded" in old_text
                assert "不可执行" in old_text
                assert old_card.get_attribute("data-actionable") == "false"
                assert old_card.locator(".approval-approve").count() == 0
                assert old_card.locator(".approval-reject").count() == 0
                assert "风险等级" not in old_text
                assert old_card.locator(".risk-medium").count() == 0
                assert "superseded" in page.locator("#approvals").inner_text()

            page.set_viewport_size({"width": 390, "height": 844})
            page.wait_for_timeout(150)
            overflow = page.evaluate(
                "() => document.documentElement.scrollWidth - window.innerWidth"
            )
            assert overflow <= 1, overflow
            assert page.locator("#approvals .approval-approve").is_visible()
            assert page.locator("#guidance-form textarea").is_visible()
            page.click("#next-step-guidance-button")
            assert page.locator("#guidance-note").evaluate(
                "el => document.activeElement === el"
            )
            page.click("#next-step-approval-button")
            assert page.locator(
                f'.approval-card[data-approval-id="{first_approval_id}"] .approval-approve'
            ).evaluate("el => document.activeElement === el")
            page.set_viewport_size({"width": 1280, "height": 900})

            prompt = "先检查最近发布和错误日志，暂不重启数据库"
            page.fill("#guidance-note", prompt)
            page.fill("#ack-note", "保留的确认草稿")
            page.fill("#close-note", "保留的关闭草稿")
            page.select_option("#dsh-pi-permission-mode", "read-only")
            page.evaluate("() => window.AIOPS_PAGE_REFRESH()")
            page.wait_for_function(
                "document.querySelector('#detail-status-badge').textContent.includes('AWAITING_HUMAN')",
                timeout=10000,
            )
            assert page.locator("#guidance-note").input_value() == prompt
            assert page.locator("#ack-note").input_value() == "保留的确认草稿"
            assert page.locator("#close-note").input_value() == "保留的关闭草稿"
            assert page.locator("#dsh-pi-permission-mode").input_value() == "read-only"
            page.select_option("#dsh-pi-permission-mode", "workspace-write")

            page.click("#guidance-form button[type=submit]")
            page.wait_for_function(
                "document.querySelector('#detail-status-badge').textContent.includes('AI_ANALYZING')"
                " && document.querySelector('#current-guidance').textContent.includes('先检查最近发布和错误日志')"
                " && document.querySelector('#diagnosis-readable').textContent.includes('旧结论')"
                " && document.querySelector('#detail-next-step').textContent.includes('等待')"
                " && document.querySelector('#detail-next-step').textContent.includes('重新分析')"
                " && document.querySelector('#timeline').textContent.includes('operator_guidance')",
                timeout=10000,
            )
            assert_superseded_history()
            assert page.locator("#approvals .approval-approve").count() == 0
            assert prompt in page.locator("#timeline").inner_text()
            assert "旧结论" in page.locator("#diagnosis-readable").inner_text()
            assert "旧诊断：payments 服务异常" in page.locator("#ai-diagnosis").inner_text()

            with httpx.Client(base_url=base, timeout=10, trust_env=False) as client:
                second_output = dict(first_output)
                second_output.update(
                    {
                        "diagnosis": "新诊断：最近发布引入配置错误",
                        "recommendation": "先只读验证服务状态并回滚发布",
                        "proposed_action": "service.status",
                        "proposed_params": {"service": "payments"},
                        "risk_level": "medium",
                        "require_human": True,
                        "confidence": 0.91,
                    }
                )
                second_diagnosis = client.post(
                    f"/api/v1/incidents/{incident_id}/ai-diagnosis",
                    json=second_output,
                    headers=headers,
                )
                assert second_diagnosis.status_code == 200, second_diagnosis.text
                assert second_diagnosis.json()["status"] == "AWAITING_HUMAN"
                second_approval_id = second_diagnosis.json()["approval"]["approval_id"]

            page.evaluate("() => window.AIOPS_PAGE_REFRESH()")
            page.wait_for_function(
                "document.querySelector('#detail-status-badge').textContent.includes('AWAITING_HUMAN')"
                " && document.querySelector('#diagnosis-readable').textContent.includes('新诊断：最近发布引入配置错误')"
                " && document.querySelector('#diagnosis-readable').textContent.includes('最新诊断')"
                " && document.querySelector('#timeline').textContent.includes('旧结论')"
                " && document.querySelector('#timeline').textContent.includes('Agent 新回应')"
                " && document.querySelector('#timeline').textContent.includes('新诊断：最近发布引入配置错误')",
                timeout=10000,
            )
            assert "批准" in page.locator("#detail-next-step").inner_text()
            assert page.locator("#approval-history").get_attribute("open") is not None
            assert_superseded_history()
            assert page.locator(
                f'.approval-card[data-approval-id="{second_approval_id}"] .approval-approve'
            ).is_visible()
            assert "新诊断：最近发布引入配置错误" in page.locator("#ai-diagnosis").inner_text()

            page.set_viewport_size({"width": 1280, "height": 900})
            page.wait_for_timeout(150)
            page.screenshot(
                path=str(tmp_path / "handoff-desktop.png"), full_page=True
            )
            page.set_viewport_size({"width": 390, "height": 844})
            page.wait_for_timeout(150)
            page.screenshot(
                path=str(tmp_path / "handoff-mobile.png"), full_page=True
            )
            page.set_viewport_size({"width": 1280, "height": 900})
            page.wait_for_timeout(150)

            page.locator(
                f'.approval-card[data-approval-id="{second_approval_id}"] .approval-approve'
            ).click()
            page.wait_for_function(
                "document.querySelector('#detail-status-badge').textContent.includes('REMEDIATING')"
                " && document.querySelector('#timeline').textContent.includes('approval_approved')"
                " && document.querySelector('#detail-next-step').textContent.includes('修复 Job')",
                timeout=10000,
            )
            assert page.locator("#action-forms").is_visible()
            assert not console_errors, console_errors
            context.close()
            browser.close()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
