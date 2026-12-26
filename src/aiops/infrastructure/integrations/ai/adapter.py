"""OpenClaw Adapter: assemble context, call agent, validate schema and policy."""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass
from typing import Any

import httpx

from aiops.infrastructure.execution.action_wrapper.registry import ActionRegistry, build_default_registry
from aiops.infrastructure.config import Settings
from aiops.domain.errors import ApiError
from aiops.infrastructure.security import redact_text
from aiops.infrastructure.integrations.ai.client import OpenClawClient, OpenClawError
from aiops.infrastructure.integrations.ai.policy import PolicyResult, review_ai_output
from aiops.infrastructure.integrations.ai.redact import build_ai_input
from aiops.infrastructure.integrations.ai.schema import AIValidationError


@dataclass
class DiagnosisResult:
    output: dict[str, Any]
    policy: PolicyResult
    ai_input: dict[str, Any]

    def public_dict(self) -> dict[str, Any]:
        return {
            "output": self.output,
            "policy": self.policy.metadata(),
        }


class OpenClawAdapter:
    def __init__(
        self,
        client: OpenClawClient,
        *,
        registry: ActionRegistry | None = None,
        settings: Settings | None = None,
    ) -> None:
        self.settings = settings or Settings()
        self.client = client
        self.registry = registry or build_default_registry(self.settings)

    def evaluate(self, context: dict[str, Any]) -> DiagnosisResult:
        ai_input = build_ai_input(context)
        incident_id = ai_input["incident_id"]
        try:
            raw_output = self.client.request_diagnosis(ai_input)
        except OpenClawError:
            raise
        try:
            policy = review_ai_output(
                raw_output,
                registry=self.registry,
                expected_incident_id=incident_id,
            )
        except ApiError as exc:
            if exc.code in {"AI_INVALID_OUTPUT", "AI_UNKNOWN_ACTION"}:
                raise
            raise
        return DiagnosisResult(
            output=policy.output,
            policy=policy,
            ai_input=ai_input,
        )

    def diagnose(self, context: dict[str, Any]) -> dict[str, Any]:
        return self.evaluate(context).output

    def write_diagnosis(
        self,
        incident_id: str,
        output: dict[str, Any],
        *,
        api_base_url: str,
        api_token: str,
        transport: httpx.BaseTransport | None = None,
        timeout_seconds: float = 10.0,
    ) -> dict[str, Any]:
        url = f"{api_base_url.rstrip('/')}/api/v1/incidents/{incident_id}/ai-diagnosis"
        try:
            with httpx.Client(
                transport=transport, timeout=timeout_seconds, trust_env=False
            ) as client:
                response = client.post(
                    url,
                    json=output,
                    headers={
                        "Authorization": f"Bearer {api_token}",
                        "Content-Type": "application/json",
                    },
                )
        except httpx.TimeoutException as exc:
            raise OpenClawError("AI_UPSTREAM_ERROR", "Incident API write timed out", retryable=True) from exc
        except httpx.HTTPError as exc:
            raise OpenClawError(
                "AI_UPSTREAM_ERROR", "Incident API write failed", retryable=True
            ) from exc
        if response.status_code >= 400:
            message = "Incident API rejected AI diagnosis"
            try:
                body = response.json()
                if isinstance(body, dict) and body.get("message"):
                    message = redact_text(body["message"], max_length=300)
            except ValueError:
                pass
            raise OpenClawError(
                "AI_UPSTREAM_ERROR", message, upstream_status=response.status_code
            )
        try:
            return response.json()
        except ValueError:
            return {}


def _cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OpenClaw AI diagnosis adapter")
    parser.add_argument("--input", help="JSON context file (default: stdin)")
    parser.add_argument("--api-url", default=None)
    parser.add_argument("--api-token", default=None)
    parser.add_argument("--no-write", action="store_true")
    args = parser.parse_args(argv)
    settings = Settings.from_env()
    if args.input:
        try:
            with open(args.input, "r", encoding="utf-8") as handle:
                raw = handle.read()
        except OSError:
            sys.stderr.write("Unable to read AI context file\n")
            return 2
    else:
        raw = sys.stdin.read()
    try:
        context = json.loads(raw)
    except json.JSONDecodeError:
        sys.stderr.write("AI context is not valid JSON\n")
        return 2
    client = OpenClawClient(
        settings.openclaw_base_url,
        api_key=settings.openclaw_api_key,
        agent_id=settings.openclaw_agent_id,
        responses_path=settings.openclaw_responses_path,
        timeout_seconds=settings.openclaw_timeout_seconds,
        max_response_bytes=settings.openclaw_max_response_bytes,
    )
    adapter = OpenClawAdapter(client, settings=settings)
    try:
        result = adapter.evaluate(context)
    except OpenClawError as exc:
        sys.stderr.write(
            json.dumps({"error": {"code": exc.code, "message": exc.message}}, ensure_ascii=False)
            + "\n"
        )
        return 5 if exc.code == "AI_TIMEOUT" else 6
    except ApiError as exc:
        sys.stderr.write(
            json.dumps({"error": {"code": exc.code, "message": exc.message}}, ensure_ascii=False)
            + "\n"
        )
        return 4
    finally:
        client.close()
    api_url = args.api_url or os.environ.get("AIOPS_API_URL")
    api_token = args.api_token or os.environ.get("AIOPS_API_TOKEN")
    written = False
    if not args.no_write and api_url and api_token:
        try:
            adapter.write_diagnosis(
                result.output["incident_id"],
                result.output,
                api_base_url=api_url,
                api_token=api_token,
            )
            written = True
        except OpenClawError as exc:
            sys.stderr.write(
                json.dumps(
                    {"error": {"code": exc.code, "message": exc.message}}, ensure_ascii=False
                )
                + "\n"
            )
            return 6
    sys.stdout.write(json.dumps(result.output, ensure_ascii=False) + "\n")
    return 0


def main() -> int:
    return _cli()


if __name__ == "__main__":
    raise SystemExit(_cli())
