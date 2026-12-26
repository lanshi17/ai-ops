"""Lightweight machine heartbeat client for fleet liveness."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Sequence

import httpx

from aiops.infrastructure.machine_report import MACHINE_ID_RE, MachineReportError, UploadError
from aiops.infrastructure.security import redact_text

EXIT_OK = 0
EXIT_API_ERROR = 1
EXIT_USAGE = 2


def send_machine_heartbeat(
    machine_id: str,
    *,
    api_url: str,
    token: str,
    timeout: float = 15.0,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, Any]:
    if not MACHINE_ID_RE.fullmatch(machine_id or ""):
        raise MachineReportError("machine_id must match ^[a-z0-9][a-z0-9_.-]{0,63}$")
    if not token:
        raise MachineReportError("API token is empty")
    if timeout <= 0:
        raise MachineReportError("timeout must be positive")
    url = api_url.rstrip("/") + f"/api/v1/machines/{machine_id}/heartbeat"
    headers = {
        "Accept": "application/json",
        "Authorization": f"Bearer {token}",
    }
    try:
        with httpx.Client(
            transport=transport,
            timeout=timeout,
            trust_env=False,
        ) as client:
            response = client.post(url, headers=headers)
    except httpx.HTTPError as exc:
        raise MachineReportError(
            f"heartbeat request failed: {type(exc).__name__}"
        ) from exc
    if response.status_code >= 400:
        code = "HTTP_ERROR"
        message = f"HTTP {response.status_code}"
        try:
            body = response.json()
        except ValueError:
            body = None
        if isinstance(body, dict):
            code = str(body.get("code") or code)
            message = str(body.get("message") or message)
        raise UploadError(
            code,
            redact_text(message, max_length=300),
            response.status_code,
        )
    try:
        body = response.json()
    except ValueError as exc:
        raise UploadError(
            "INVALID_RESPONSE",
            "heartbeat response was not valid JSON",
            response.status_code,
        ) from exc
    if not isinstance(body, dict):
        raise UploadError(
            "INVALID_RESPONSE",
            "heartbeat response must be a JSON object",
            response.status_code,
        )
    return body


def heartbeat_main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Send one machine heartbeat to the Incident API"
    )
    parser.add_argument(
        "--machine-id",
        default=os.environ.get("AIOPS_MACHINE_ID") or None,
        help="Machine identifier (default: AIOPS_MACHINE_ID)",
    )
    parser.add_argument(
        "--api-url",
        default=os.environ.get("AIOPS_INCIDENT_API_URL") or "http://127.0.0.1:8080",
        help="Incident API base URL (default: AIOPS_INCIDENT_API_URL or 127.0.0.1:8080)",
    )
    parser.add_argument(
        "--api-token-env",
        default="AIOPS_API_TOKEN",
        help="Environment variable holding the Bearer token (default: AIOPS_API_TOKEN)",
    )
    parser.add_argument("--request-timeout", type=float, default=15.0)
    args = parser.parse_args(argv)

    def fail(message: str) -> int:
        sys.stdout.write(
            json.dumps({"ok": False, "error": message}, ensure_ascii=False) + "\n"
        )
        return EXIT_USAGE

    if not args.machine_id:
        return fail("--machine-id or AIOPS_MACHINE_ID is required")
    if not MACHINE_ID_RE.fullmatch(args.machine_id):
        return fail("machine_id must match ^[a-z0-9][a-z0-9_.-]{0,63}$")
    if args.request_timeout <= 0:
        return fail("--request-timeout must be positive")
    token = os.environ.get(args.api_token_env) or ""
    if not token:
        return fail(f"environment variable {args.api_token_env} is required")
    try:
        body = send_machine_heartbeat(
            args.machine_id,
            api_url=args.api_url,
            token=token,
            timeout=args.request_timeout,
        )
    except UploadError as exc:
        sys.stdout.write(
            json.dumps(
                {
                    "ok": False,
                    "machine_id": args.machine_id,
                    "heartbeat": False,
                    "error": {
                        "code": exc.code,
                        "message": exc.message,
                        "status_code": exc.status_code,
                    },
                },
                ensure_ascii=False,
            )
            + "\n"
        )
        return EXIT_API_ERROR
    except MachineReportError as exc:
        return fail(str(exc))
    sys.stdout.write(
        json.dumps(
            {
                "ok": True,
                "machine_id": body.get("machine_id") or args.machine_id,
                "status": body.get("status"),
                "last_seen_at": body.get("last_seen_at"),
                "heartbeat": bool(body.get("heartbeat", True)),
            },
            ensure_ascii=False,
            sort_keys=True,
        )
        + "\n"
    )
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(heartbeat_main())
