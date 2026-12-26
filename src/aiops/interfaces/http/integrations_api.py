"""Webhook, Feishu event and notification callback API router."""

from __future__ import annotations

import json
import logging
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response

from aiops.infrastructure.integrations.approvals.callback import normalize_callback_payload
from aiops.infrastructure.config import Settings
from aiops.domain.errors import ApiError
from aiops.interfaces.integrations.feishu import FeishuClient, FeishuError, FeishuNotConfigured, FeishuVerificationError, handle_feishu_card_action, handle_feishu_message, parse_feishu_event
from aiops.interfaces.http.ingest import normalize_webhook
from aiops.infrastructure.security import verify_callback_signature
from aiops.application.services.service import IncidentService

logger = logging.getLogger("aiops.api")


def build_integrations_router(
    *,
    get_service,
    _request_id,
    require_webhook_auth,
) -> APIRouter:
    router = APIRouter()
    # ---------------------------------------------------------------- webhooks

    async def _ingest_webhook(
        source: str, request: Request, service: IncidentService
    ) -> JSONResponse:
        raw = await request.body()
        if len(raw) > request.app.state.settings.max_request_bytes:
            raise ApiError("REQUEST_TOO_LARGE", "Webhook body exceeds configured limit")
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ApiError("WEBHOOK_INVALID", "Webhook body is not valid JSON") from exc
        normalized = normalize_webhook(source, payload)
        incidents: list[dict[str, Any]] = []
        created = 0
        deduplicated = 0
        resolved = 0
        suppressed = 0
        for item in normalized:
            response, status_code = service.create_incident(
                item, request_id=_request_id(request)
            )
            incidents.append(response)
            if status_code == 201:
                created += 1
            elif response.get("resolved"):
                resolved += 1
            elif response.get("suppressed"):
                suppressed += 1
            elif response.get("deduplicated") or response.get("duplicate"):
                deduplicated += 1
        return JSONResponse(
            status_code=201 if created > 0 else 200,
            content={
                "source": source,
                "normalized": len(normalized),
                "created": created,
                "deduplicated": deduplicated,
                "resolved": resolved,
                "suppressed": suppressed,
                "incidents": incidents,
            },
        )

    @router.post("/api/v1/webhooks/alertmanager", dependencies=[Depends(require_webhook_auth)])
    async def webhook_alertmanager(
        request: Request, service: IncidentService = Depends(get_service)
    ) -> JSONResponse:
        return await _ingest_webhook("alertmanager", request, service)

    @router.post("/api/v1/webhooks/zabbix", dependencies=[Depends(require_webhook_auth)])
    async def webhook_zabbix(
        request: Request, service: IncidentService = Depends(get_service)
    ) -> JSONResponse:
        return await _ingest_webhook("zabbix", request, service)

    # ---------------------------------------------------------------- Feishu bot events

    @router.post("/api/v1/feishu/events")
    async def feishu_events(
        request: Request,
        service: IncidentService = Depends(get_service),
    ) -> Response:
        settings_obj: Settings = request.app.state.settings
        raw = await request.body()
        if len(raw) > settings_obj.max_request_bytes:
            raise ApiError("REQUEST_TOO_LARGE", "Feishu event body exceeds configured limit")
        try:
            envelope = parse_feishu_event(raw, request.headers, settings_obj)
        except FeishuNotConfigured as exc:
            return JSONResponse(
                status_code=503,
                content={
                    "ok": False,
                    "error": "FEISHU_NOT_CONFIGURED",
                    "message": str(exc),
                },
            )
        except FeishuVerificationError as exc:
            logger.warning(
                "feishu_event_rejected request_id=%s reason=%s",
                _request_id(request),
                str(exc),
            )
            return JSONResponse(
                status_code=403,
                content={"ok": False, "error": "FEISHU_EVENT_REJECTED"},
            )
        if envelope["kind"] == "challenge":
            return JSONResponse(status_code=200, content={"challenge": envelope["challenge"]})
        if envelope.get("kind") == "card_action" or str(
            envelope.get("event_type") or ""
        ).startswith("card.action.trigger"):
            try:
                card_result = handle_feishu_card_action(
                    envelope,
                    settings_obj,
                    service.session,
                    service,
                )
            except FeishuError as exc:
                logger.error(
                    "feishu_card_failed request_id=%s error_type=%s",
                    _request_id(request),
                    type(exc).__name__,
                )
                return JSONResponse(
                    status_code=200,
                    content={
                        "ok": True,
                        "accepted": False,
                        "error": {"code": "FEISHU_CARD_PROCESSING_FAILED"},
                        "toast": {
                            "type": "error",
                            "content": "审批卡片处理失败，请重试或打开 Dashboard",
                        },
                    },
                )
            return JSONResponse(status_code=200, content=card_result)
        client = getattr(request.app.state, "feishu_client", None)
        temporary_client: FeishuClient | None = None
        if client is None and settings_obj.feishu_app_id and settings_obj.feishu_app_secret:
            temporary_client = FeishuClient(
                settings_obj.feishu_app_id,
                settings_obj.feishu_app_secret,
                api_base_url=settings_obj.feishu_api_base_url,
            )
            client = temporary_client
        try:
            result = handle_feishu_message(
                envelope,
                settings_obj,
                service.session,
                service,
                reply_client=client,
            )
        except FeishuError as exc:
            logger.error(
                "feishu_event_failed request_id=%s error_type=%s",
                _request_id(request),
                type(exc).__name__,
            )
            return JSONResponse(
                status_code=500,
                content={"ok": False, "error": "FEISHU_EVENT_PROCESSING_FAILED"},
            )
        finally:
            if temporary_client is not None:
                temporary_client.close()
        return JSONResponse(status_code=200, content=result)

    # ---------------------------------------------------------------- callbacks

    @router.post("/api/v1/callbacks/notification-hub")
    async def notification_callback(
        request: Request, service: IncidentService = Depends(get_service)
    ) -> dict[str, Any]:
        raw = await request.body()
        settings_obj: Settings = request.app.state.settings
        if len(raw) > settings_obj.max_request_bytes:
            raise ApiError("REQUEST_TOO_LARGE", "Callback body exceeds configured limit")
        timestamp = request.headers.get("X-Notify-Timestamp") or request.headers.get(
            "X-AIOPS-Timestamp"
        )
        signature = request.headers.get("X-Notify-Signature") or request.headers.get(
            "X-AIOPS-Signature"
        )
        ok, error_code, message = verify_callback_signature(
            settings_obj.callback_secret,
            timestamp,
            raw,
            signature,
            tolerance_seconds=settings_obj.callback_tolerance_seconds,
        )
        if not ok:
            request.app.state.metrics.inc(
                "aiops_callbacks_total", outcome="rejected", decision="invalid_signature"
            )
            raise ApiError(error_code or "CALLBACK_SIGNATURE_INVALID", message or "Callback rejected")
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ApiError("BAD_REQUEST", "Callback body is not valid JSON") from exc
        envelope = normalize_callback_payload(payload)
        try:
            result = service.process_callback(envelope)
        except ApiError:
            request.app.state.metrics.inc(
                "aiops_callbacks_total", outcome="rejected", decision=envelope.decision
            )
            raise
        if result.get("idempotent"):
            request.app.state.metrics.inc(
                "aiops_callbacks_total", outcome="replay", decision=envelope.decision
            )
        return result


    return router
