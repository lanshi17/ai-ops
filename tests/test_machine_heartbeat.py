from __future__ import annotations

import json

import httpx
import pytest

from aiops import machine_heartbeat
from aiops.machine_heartbeat import (
    EXIT_API_ERROR,
    EXIT_OK,
    EXIT_USAGE,
    heartbeat_main,
    send_machine_heartbeat,
)
from aiops.machine_report import MachineReportError, UploadError


MACHINE_RESPONSE = {
    "machine_id": "host-a",
    "status": "online",
    "last_seen_at": "2026-12-22T13:00:00.000000Z",
    "heartbeat": True,
}


def test_send_machine_heartbeat_request_and_errors():
    seen: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(
            {
                "method": request.method,
                "url": str(request.url),
                "authorization": request.headers.get("Authorization"),
                "content": request.content,
            }
        )
        return httpx.Response(200, json=MACHINE_RESPONSE)

    response = send_machine_heartbeat(
        "host-a",
        api_url="http://api.test/",
        token="synthetic-token",
        timeout=7.0,
        transport=httpx.MockTransport(handler),
    )
    assert response == MACHINE_RESPONSE
    assert seen == [
        {
            "method": "POST",
            "url": "http://api.test/api/v1/machines/host-a/heartbeat",
            "authorization": "Bearer synthetic-token",
            "content": b"",
        }
    ]

    def reject(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            401,
            json={"code": "UNAUTHENTICATED", "message": "Missing or invalid API token"},
        )

    with pytest.raises(UploadError) as exc_info:
        send_machine_heartbeat(
            "host-a",
            api_url="http://api.test",
            token="bad-token",
            transport=httpx.MockTransport(reject),
        )
    assert exc_info.value.code == "UNAUTHENTICATED"
    assert exc_info.value.status_code == 401
    assert "bad-token" not in exc_info.value.message

    def broken(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection failed", request=request)

    with pytest.raises(MachineReportError, match="heartbeat request failed"):
        send_machine_heartbeat(
            "host-a",
            api_url="http://api.test",
            token="token",
            transport=httpx.MockTransport(broken),
        )
    with pytest.raises(MachineReportError, match="token is empty"):
        send_machine_heartbeat("host-a", api_url="http://api.test", token="")
    with pytest.raises(MachineReportError, match="machine_id"):
        send_machine_heartbeat("Bad ID", api_url="http://api.test", token="token")
    with pytest.raises(MachineReportError, match="timeout"):
        send_machine_heartbeat(
            "host-a", api_url="http://api.test", token="token", timeout=0
        )

    def invalid_json(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"not-json")

    with pytest.raises(UploadError, match="valid JSON"):
        send_machine_heartbeat(
            "host-a",
            api_url="http://api.test",
            token="token",
            transport=httpx.MockTransport(invalid_json),
        )


def test_heartbeat_cli_success_and_error_paths(monkeypatch, capsys):
    monkeypatch.setenv("TEST_HEARTBEAT_TOKEN", "synthetic-secret-token")
    calls: list[dict] = []

    def fake_send(machine_id, *, api_url, token, timeout):
        calls.append(
            {
                "machine_id": machine_id,
                "api_url": api_url,
                "token": token,
                "timeout": timeout,
            }
        )
        return MACHINE_RESPONSE

    monkeypatch.setattr(machine_heartbeat, "send_machine_heartbeat", fake_send)
    code = heartbeat_main(
        [
            "--machine-id",
            "host-a",
            "--api-url",
            "http://api.test",
            "--api-token-env",
            "TEST_HEARTBEAT_TOKEN",
            "--request-timeout",
            "5",
        ]
    )
    assert code == EXIT_OK
    stdout = capsys.readouterr().out
    assert "synthetic-secret-token" not in stdout
    assert json.loads(stdout) == {
        "ok": True,
        "machine_id": "host-a",
        "status": "online",
        "last_seen_at": "2026-12-22T13:00:00.000000Z",
        "heartbeat": True,
    }
    assert calls == [
        {
            "machine_id": "host-a",
            "api_url": "http://api.test",
            "token": "synthetic-secret-token",
            "timeout": 5.0,
        }
    ]

    monkeypatch.delenv("TEST_HEARTBEAT_TOKEN", raising=False)
    missing_token = heartbeat_main(
        [
            "--machine-id",
            "host-a",
            "--api-token-env",
            "TEST_HEARTBEAT_TOKEN",
        ]
    )
    assert missing_token == EXIT_USAGE
    assert "TEST_HEARTBEAT_TOKEN" in json.loads(capsys.readouterr().out)["error"]
    assert heartbeat_main([]) == EXIT_USAGE
    assert "machine-id" in json.loads(capsys.readouterr().out)["error"]
    assert heartbeat_main(["--machine-id", "Bad ID"]) == EXIT_USAGE
    assert "machine_id" in json.loads(capsys.readouterr().out)["error"]
    monkeypatch.setenv("TEST_HEARTBEAT_TOKEN", "synthetic-secret-token")
    assert (
        heartbeat_main(
            [
                "--machine-id",
                "host-a",
                "--api-token-env",
                "TEST_HEARTBEAT_TOKEN",
                "--request-timeout",
                "0",
            ]
        )
        == EXIT_USAGE
    )
    assert "timeout" in json.loads(capsys.readouterr().out)["error"]

    def fake_reject(machine_id, *, api_url, token, timeout):
        raise UploadError("UNAUTHENTICATED", "Missing or invalid API token", 401)

    monkeypatch.setattr(machine_heartbeat, "send_machine_heartbeat", fake_reject)
    rejected = heartbeat_main(
        [
            "--machine-id",
            "host-a",
            "--api-token-env",
            "TEST_HEARTBEAT_TOKEN",
        ]
    )
    assert rejected == EXIT_API_ERROR
    rejected_output = capsys.readouterr().out
    assert "synthetic-secret-token" not in rejected_output
    rejected_body = json.loads(rejected_output)
    assert rejected_body["ok"] is False
    assert rejected_body["heartbeat"] is False
    assert rejected_body["error"]["code"] == "UNAUTHENTICATED"
    assert rejected_body["error"]["status_code"] == 401

    def fake_transport_error(machine_id, *, api_url, token, timeout):
        raise MachineReportError("heartbeat request failed: ConnectError")

    monkeypatch.setattr(
        machine_heartbeat, "send_machine_heartbeat", fake_transport_error
    )
    transport_error = heartbeat_main(
        [
            "--machine-id",
            "host-a",
            "--api-token-env",
            "TEST_HEARTBEAT_TOKEN",
        ]
    )
    assert transport_error == EXIT_USAGE
    assert "heartbeat request failed" in json.loads(capsys.readouterr().out)["error"]
