"""Real-machine Action Wrapper checks against actual scattered host scripts.

Skipped by default so the portable test suite never depends on host paths.
Run explicitly with AIOPS_SCRIPT_MANIFEST pointing at a machine-local manifest
such as data/scripts-manifest.yaml on this machine.
"""

from __future__ import annotations

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from aiops.action_wrapper import (
    EXIT_EXECUTION_FAILED,
    EXIT_OK,
    ActionWrapper,
    build_default_registry,
)
from aiops.action_wrapper.idempotency import ActionIdempotencyStore

from conftest import make_settings

OUTPUT_KEYS = {"success", "incident_id", "action", "target", "result", "error", "duration_ms"}


class _NotifyHandler(BaseHTTPRequestHandler):
    captured: list[dict] = []

    def do_POST(self):  # noqa: N802 - http.server API
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        self.__class__.captured.append(
            {
                "path": self.path,
                "authorization": self.headers.get("Authorization"),
                "body": json.loads(raw.decode("utf-8")),
            }
        )
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"delivered":true}')

    def log_message(self, format, *args):  # noqa: A002 - silence test server
        return


def _payload(action: str, params: dict, incident_id: str = "INC-2026-REAL0001") -> dict:
    return {
        "incident_id": incident_id,
        "action": action,
        "target": "local",
        "params": params,
    }


def test_real_machine_scripts_wrapper_and_inventory(tmp_path, monkeypatch):
    manifest_path = os.environ.get("AIOPS_SCRIPT_MANIFEST")
    if not manifest_path:
        pytest.skip("AIOPS_SCRIPT_MANIFEST not set; real-machine script test skipped")
    assert os.path.isfile(manifest_path), manifest_path

    settings = make_settings(
        tmp_path,
        repository_root=str(tmp_path / "repo"),
        allowed_targets=("local",),
        linux_allowed_hosts=("local",),
        script_manifest=manifest_path,
    )
    registry = build_default_registry(settings)
    names = set(registry.names())
    for expected in (
        "notify.send",
        "deploy.run",
        "certbot.init",
        "firewall.cloudflare_sync",
        "mihomo.upgrade",
        "network.status",
        "mihomo.stack.check",
    ):
        assert expected in names
    metadata = {item["name"]: item for item in registry.describe()}
    assert metadata["notify.send"]["source_script"].endswith("notify.sh")
    assert metadata["network.status"]["read_only"] is True
    assert metadata["mihomo.stack.check"]["read_only"] is True

    wrapper = ActionWrapper(
        registry,
        settings=settings,
        idempotency_store=ActionIdempotencyStore(settings.action_state_db_path),
    )

    _NotifyHandler.captured = []
    server = HTTPServer(("127.0.0.1", 0), _NotifyHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        monkeypatch.setenv("NOTIFY_URL", f"http://127.0.0.1:{server.server_address[1]}/notify")
        monkeypatch.setenv("NOTIFY_TOKEN", "local-machine-test-token")
        monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
        monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
        notify_body = _payload(
            "notify.send",
            {
                "level": "success",
                "title": "AIOps real machine test",
                "content": "Executed existing notify.sh through the Action Wrapper",
            },
        )
        notify_output, notify_code = wrapper.execute(notify_body)
        assert notify_code == EXIT_OK, notify_output
        assert set(notify_output) == OUTPUT_KEYS
        assert notify_output["success"] is True
        assert notify_output["result"]["script"] == "notify.sh"
        assert notify_output["result"]["exit_code"] == 0
        assert len(_NotifyHandler.captured) == 1
        request = _NotifyHandler.captured[0]
        assert request["path"] == "/notify"
        assert request["authorization"] == "Bearer local-machine-test-token"
        body = request["body"]
        assert body["title"] == "AIOps real machine test"
        assert body["level"] == "success"
        assert body["content"].startswith("Executed existing notify.sh")
        assert body["tags"] == ["infra"]
        assert body["metadata"]["service"] == "scripts"

        duplicate, duplicate_code = wrapper.execute(notify_body)
        assert duplicate_code == EXIT_OK
        assert duplicate["result"]["duplicate"] is True
        assert len(_NotifyHandler.captured) == 1
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    upgrade_output, upgrade_code = wrapper.execute(
        _payload("mihomo.upgrade", {"check_only": True}, "INC-2026-REAL0002")
    )
    assert upgrade_code == EXIT_OK, upgrade_output
    assert upgrade_output["success"] is True
    assert upgrade_output["result"]["script"] == "upgrade-mihomo.sh"
    assert upgrade_output["result"]["exit_code"] == 0
    assert "Mihomo Meta" in upgrade_output["result"]["stdout_summary"]
    assert "目标" in upgrade_output["result"]["stdout_summary"]

    for action, incident_id in (
        ("network.status", "INC-2026-REAL0003"),
        ("mihomo.stack.check", "INC-2026-REAL0004"),
    ):
        output, code = wrapper.execute(_payload(action, {}, incident_id))
        assert set(output) == OUTPUT_KEYS
        if code == EXIT_OK:
            assert output["success"] is True
            assert output["result"]["exit_code"] == 0
        else:
            assert code == EXIT_EXECUTION_FAILED, output
            assert output["success"] is False
            assert output["error"]["code"] == "SCRIPT_FAILED"
            assert output["error"]["details"]["exit_code"] == 1
            assert output["error"]["details"]["stdout_summary"]

    disabled_settings = make_settings(
        tmp_path,
        repository_root=str(tmp_path / "repo"),
        allowed_targets=("local",),
        linux_allowed_hosts=("local",),
        script_manifest=manifest_path,
        prod_scripts_enabled=False,
        action_state_db_path=str(tmp_path / "disabled-state.db"),
    )
    disabled_wrapper = ActionWrapper(
        build_default_registry(disabled_settings),
        settings=disabled_settings,
    )
    forbidden, forbidden_code = disabled_wrapper.execute(
        _payload("deploy.run", {"init": False}, "INC-2026-REAL0005")
    )
    assert forbidden_code == 4
    assert forbidden["error"]["code"] == "FORBIDDEN_ACTION"
