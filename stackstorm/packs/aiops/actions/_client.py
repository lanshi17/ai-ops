"""Minimal stdlib Incident API client for StackStorm pack actions."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


class ApiClientError(RuntimeError):
    def __init__(self, message: str, code: str = "API_ERROR", status: int | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.status = status


class IncidentApiClient:
    def __init__(
        self,
        base_url: str | None = None,
        token: str | None = None,
        *,
        timeout_seconds: float = 15.0,
    ) -> None:
        self.base_url = (
            base_url or os.environ.get("AIOPS_API_URL", "http://127.0.0.1:8080")
        ).rstrip("/")
        self.token = token or os.environ.get("AIOPS_API_TOKEN")
        self.timeout_seconds = timeout_seconds

    def request(
        self,
        method: str,
        path: str,
        payload: Any = None,
        *,
        headers: dict[str, str] | None = None,
        token: str | None = None,
    ) -> tuple[int, Any]:
        url = self.base_url + path
        data = None
        request_headers = {"Accept": "application/json", "User-Agent": "aiops-stackstorm-pack/0.1"}
        if payload is not None:
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            request_headers["Content-Type"] = "application/json"
        effective_token = token if token is not None else self.token
        if effective_token:
            request_headers["Authorization"] = f"Bearer {effective_token}"
        if headers:
            request_headers.update(headers)
        request = urllib.request.Request(url, data=data, headers=request_headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_seconds) as response:
                body = response.read().decode("utf-8")
                return response.status, json.loads(body) if body else {}
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(body)
            except ValueError:
                parsed = {"code": "API_ERROR", "message": body[:300]}
            raise ApiClientError(
                str(parsed.get("message") or f"HTTP {exc.code}"),
                code=str(parsed.get("code") or "API_ERROR"),
                status=exc.code,
            ) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ApiClientError(f"Incident API request failed: {type(exc).__name__}") from exc

    def get(self, path: str) -> Any:
        return self.request("GET", path)[1]

    def post(self, path: str, payload: Any = None, **kwargs: Any) -> Any:
        return self.request("POST", path, payload, **kwargs)[1]


def quote_path(value: str) -> str:
    return urllib.parse.quote(value, safe="")

