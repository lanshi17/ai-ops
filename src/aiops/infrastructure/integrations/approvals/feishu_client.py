"""Feishu Open API client shared by control plane and host triage worker."""

from __future__ import annotations

import json
import threading
import time
from typing import Any
from urllib.parse import quote

import httpx

from aiops.infrastructure.security import redact_text

FEISHU_REPLY_TIMEOUT_SECONDS = 10.0


class FeishuError(Exception):
    pass


class FeishuNotConfigured(FeishuError):
    pass


class FeishuApiError(FeishuError):
    pass


class FeishuClient:
    """Minimal Feishu Open API client for bot replies in message threads."""

    def __init__(
        self,
        app_id: str,
        app_secret: str,
        *,
        api_base_url: str = "https://open.feishu.cn",
        timeout_seconds: float = FEISHU_REPLY_TIMEOUT_SECONDS,
        transport: httpx.BaseTransport | None = None,
        http_client: httpx.Client | None = None,
    ) -> None:
        if not app_id or not app_secret:
            raise FeishuNotConfigured("Feishu app credentials are not configured")
        self.app_id = app_id
        self.app_secret = app_secret
        self.base_url = api_base_url.rstrip("/")
        self._owns_client = http_client is None
        self._client = http_client or httpx.Client(
            timeout=httpx.Timeout(timeout_seconds),
            transport=transport,
            trust_env=False,
        )
        self._token: str | None = None
        self._token_expires_at = 0.0
        self._token_lock = threading.Lock()

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> "FeishuClient":
        return self

    def __exit__(self, *_args: Any) -> None:
        self.close()

    def _tenant_access_token(self) -> str:
        with self._token_lock:
            if self._token and time.monotonic() < self._token_expires_at:
                return self._token
            response = self._client.post(
                self.base_url + "/open-apis/auth/v3/tenant_access_token/internal",
                json={"app_id": self.app_id, "app_secret": self.app_secret},
            )
            data = response.json() if response.content else {}
            if response.status_code != 200 or data.get("code", -1) != 0:
                raise FeishuApiError(
                    "Feishu tenant token request failed: "
                    + redact_text(str(data.get("msg") or f"HTTP {response.status_code}"), max_length=200)
                )
            token = data.get("tenant_access_token")
            if not isinstance(token, str) or not token:
                raise FeishuApiError("Feishu tenant token response is empty")
            expire = int(data.get("expire") or 7200)
            self._token = token
            self._token_expires_at = time.monotonic() + max(60, expire - 60)
            return token

    def reply_text(self, message_id: str, text: str) -> str | None:
        token = self._tenant_access_token()
        response = self._client.post(
            self.base_url
            + "/open-apis/im/v1/messages/"
            + quote(message_id, safe="")
            + "/reply",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "msg_type": "text",
                "content": json.dumps({"text": text}, ensure_ascii=False),
            },
        )
        data = response.json() if response.content else {}
        if response.status_code != 200 or data.get("code", -1) != 0:
            raise FeishuApiError(
                "Feishu reply failed: "
                + redact_text(str(data.get("msg") or f"HTTP {response.status_code}"), max_length=200)
            )
        result = data.get("data")
        return str(result.get("message_id")) if isinstance(result, dict) and result.get("message_id") else None

    def send_card(
        self,
        receive_id: str,
        card: dict[str, Any],
        *,
        receive_id_type: str = "chat_id",
    ) -> str | None:
        token = self._tenant_access_token()
        response = self._client.post(
            self.base_url + "/open-apis/im/v1/messages",
            params={"receive_id_type": receive_id_type},
            headers={"Authorization": f"Bearer {token}"},
            json={
                "receive_id": receive_id,
                "msg_type": "interactive",
                "content": json.dumps(card, ensure_ascii=False),
            },
        )
        data = response.json() if response.content else {}
        if response.status_code != 200 or data.get("code", -1) != 0:
            raise FeishuApiError(
                "Feishu card send failed: "
                + redact_text(
                    str(data.get("msg") or f"HTTP {response.status_code}"),
                    max_length=200,
                )
            )
        result = data.get("data")
        return (
            str(result.get("message_id"))
            if isinstance(result, dict) and result.get("message_id")
            else None
        )
