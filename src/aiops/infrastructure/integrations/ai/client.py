"""HTTP client for the independently deployed OpenClaw ops-agent."""

from __future__ import annotations

import json
from typing import Any

import httpx

from aiops.infrastructure.security import redact_text


class OpenClawError(Exception):
    def __init__(
        self,
        code: str,
        message: str,
        *,
        upstream_status: int | None = None,
        retryable: bool = False,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.upstream_status = upstream_status
        self.retryable = retryable


def _extract_json_candidate(payload: Any) -> Any:
    if isinstance(payload, str):
        text = payload.strip()
        if not text:
            raise OpenClawError("AI_EMPTY_RESPONSE", "OpenClaw returned an empty response")
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise OpenClawError(
                "AI_INVALID_OUTPUT", "OpenClaw response text is not valid JSON"
            ) from exc
    if isinstance(payload, list):
        for item in payload:
            try:
                return _extract_json_candidate(item)
            except OpenClawError:
                continue
        raise OpenClawError(
            "AI_INVALID_OUTPUT", "OpenClaw response list did not contain a JSON diagnosis"
        )
    if not isinstance(payload, dict):
        raise OpenClawError("AI_INVALID_OUTPUT", "OpenClaw response is not a JSON object")

    required = {
        "incident_id",
        "diagnosis",
        "confidence",
        "recommendation",
        "proposed_action",
        "risk_level",
        "require_human",
        "evidence",
        "reasoning_summary",
    }
    if required.issubset(payload.keys()):
        return payload
    if "output_text" in payload:
        return _extract_json_candidate(payload["output_text"])
    if "output" in payload:
        output = payload["output"]
        if isinstance(output, str):
            return _extract_json_candidate(output)
        if isinstance(output, dict):
            return _extract_json_candidate(output)
        if isinstance(output, list):
            return _extract_json_candidate(output)
    if "response" in payload:
        return _extract_json_candidate(payload["response"])
    if "result" in payload:
        return _extract_json_candidate(payload["result"])
    if isinstance(payload.get("choices"), list) and payload["choices"]:
        first = payload["choices"][0]
        if isinstance(first, dict):
            message = first.get("message")
            if isinstance(message, dict) and "content" in message:
                return _extract_json_candidate(message["content"])
    if "content" in payload:
        return _extract_json_candidate(payload["content"])
    for text_key in ("text", "output_text"):
        if isinstance(payload.get(text_key), str):
            try:
                return _extract_json_candidate(payload[text_key])
            except OpenClawError:
                pass
    if "diagnosis" in payload and "proposed_action" in payload:
        return payload
    raise OpenClawError(
        "AI_INVALID_OUTPUT", "OpenClaw response did not contain a diagnosis object"
    )


class OpenClawClient:
    def __init__(
        self,
        base_url: str,
        *,
        api_key: str | None = None,
        agent_id: str = "ops-agent",
        responses_path: str = "/v1/responses",
        timeout_seconds: float = 15.0,
        max_response_bytes: int = 65536,
        transport: httpx.BaseTransport | None = None,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.agent_id = agent_id
        self.responses_path = responses_path if responses_path.startswith("/") else f"/{responses_path}"
        self.timeout_seconds = float(timeout_seconds)
        self.max_response_bytes = int(max_response_bytes)
        self._owns_client = http_client is None
        self._client = http_client or httpx.Client(
            base_url=self.base_url,
            timeout=httpx.Timeout(self.timeout_seconds),
            transport=transport,
            trust_env=False,
        )

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def request_diagnosis(self, ai_input: dict[str, Any]) -> dict[str, Any]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "unified-aiops-openclaw-adapter/0.1",
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        body = {
            "agent_id": self.agent_id,
            "input": ai_input,
            "max_output_bytes": self.max_response_bytes,
        }
        try:
            response = self._client.post(
                self.responses_path,
                json=body,
                headers=headers,
                timeout=self.timeout_seconds,
            )
        except httpx.TimeoutException as exc:
            raise OpenClawError(
                "AI_TIMEOUT", "OpenClaw request timed out", retryable=True
            ) from exc
        except httpx.HTTPError as exc:
            raise OpenClawError(
                "AI_UPSTREAM_ERROR",
                f"OpenClaw request failed: {type(exc).__name__}",
                retryable=True,
            ) from exc
        content = response.content or b""
        if len(content) > self.max_response_bytes:
            raise OpenClawError(
                "AI_UPSTREAM_ERROR",
                "OpenClaw response exceeded maximum size",
                upstream_status=response.status_code,
            )
        if response.status_code >= 500:
            raise OpenClawError(
                "AI_UPSTREAM_ERROR",
                f"OpenClaw returned HTTP {response.status_code}",
                upstream_status=response.status_code,
                retryable=True,
            )
        if response.status_code >= 400:
            raise OpenClawError(
                "AI_UPSTREAM_ERROR",
                f"OpenClaw rejected the request with HTTP {response.status_code}",
                upstream_status=response.status_code,
                retryable=response.status_code == 429,
            )
        if not content.strip():
            raise OpenClawError("AI_EMPTY_RESPONSE", "OpenClaw returned an empty response")
        try:
            payload = response.json()
        except (ValueError, json.JSONDecodeError) as exc:
            raise OpenClawError(
                "AI_INVALID_OUTPUT", "OpenClaw response is not valid JSON"
            ) from exc
        try:
            return _extract_json_candidate(payload)
        except OpenClawError as exc:
            exc.message = redact_text(exc.message, max_length=500)
            raise
