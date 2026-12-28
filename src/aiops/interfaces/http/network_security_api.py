"""Network attack monitoring, exposure and prevention block-list API router."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from aiops.application.identity import Principal
from aiops.application.network_security import (
    NetworkSecurityService,
    normalize_network_security_webhook,
)
from aiops.application.services.service import IncidentService
from aiops.contracts.schemas import (
    IncidentCreate,
    NetworkBlockRuleCreate,
    NetworkAttackReportCreate,
    NetworkSecurityEventCreate,
    NetworkSecurityEventStatusRequest,
)
from aiops.domain.errors import ApiError
from aiops.infrastructure.security import parse_datetime

HIGH_RISK_EVENT_SEVERITIES = frozenset({"critical", "high"})


def _incident_payload(event: dict[str, Any]) -> IncidentCreate:
    event_id = str(event["event_id"])
    src_ip = event.get("src_ip")
    dst_ip = event.get("dst_ip")
    dst_port = event.get("dst_port")
    alert = {
        "alert_name": event["event_type"],
        "status": "firing",
        "event_id": event_id,
        "external_id": event.get("external_id"),
        "sensor": event.get("sensor"),
        "action": event.get("action"),
        "rule_id": event.get("rule_id"),
        "labels": {
            "source": "network-security",
            "sensor": str(event.get("sensor") or "network-security"),
            "event_type": str(event.get("event_type") or "network-security-event"),
            **({"src_ip": src_ip} if src_ip else {}),
            **({"dst_ip": dst_ip} if dst_ip else {}),
            **({"dst_port": str(dst_port)} if dst_port is not None else {}),
            **({"protocol": str(event["protocol"])} if event.get("protocol") else {}),
            **({"machine_id": str(event["machine_id"])} if event.get("machine_id") else {}),
        },
        "occurred_at": event.get("occurred_at"),
    }
    occurred_at = None
    if event.get("occurred_at"):
        try:
            occurred_at = parse_datetime(str(event["occurred_at"]))
        except ValueError:
            occurred_at = None
    return IncidentCreate(
        source="network-security",
        service=str(event.get("sensor") or "network-security")[:256],
        target=str(
            event.get("target") or src_ip or dst_ip or "unknown"
        )[:256],
        severity=event["severity"],
        fingerprint=f"netsec-{event['fingerprint']}"[:256],
        machine_id=event.get("machine_id"),
        alert=alert,
        occurred_at=occurred_at,
    )


def _create_incident_for_event(
    event: dict[str, Any],
    *,
    api: IncidentService,
    request: Request,
    request_id: str,
    allowed_machine_ids: frozenset[str] | None,
    network_service: NetworkSecurityService,
    actor: str,
    actor_role: str,
) -> tuple[str | None, dict[str, Any] | None, bool]:
    try:
        response, status_code = api.create_incident(
            _incident_payload(event),
            request_id=request_id,
            allowed_machine_ids=allowed_machine_ids,
        )
    except ApiError as exc:
        return None, {"code": exc.code, "message": exc.message}, False
    incident_id = response.get("incident_id")
    if not incident_id:
        incident = response.get("incident")
        if isinstance(incident, dict):
            incident_id = incident.get("incident_id")
    if not incident_id:
        return None, {
            "code": "INCIDENT_LINK_FAILED",
            "message": "Incident response did not include an incident_id",
        }, False
    try:
        network_service.attach_incident(
            str(event["event_id"]),
            str(incident_id),
            actor=actor,
            actor_role=actor_role,
            request_id=request_id,
        )
    except ApiError as exc:
        return (
            str(incident_id),
            {"code": exc.code, "message": exc.message},
            status_code == 201,
        )
    return str(incident_id), None, status_code == 201


def build_network_security_router(
    *,
    authenticate,
    require_role,
    require_webhook_auth,
    get_service,
    get_session,
    _machine_scope,
    _require_machine_access,
    _request_id,
) -> APIRouter:
    router = APIRouter()

    def _event_in_scope(
        principal: Principal, event: dict[str, Any], *, event_id: str
    ) -> None:
        scope = _machine_scope(principal)
        if scope is not None and event.get("machine_id") not in scope:
            raise ApiError(
                "FORBIDDEN",
                "Network security event is outside the user's machine scope",
                details={"event_id": event_id},
            )

    # ---------------------------------------------------------------- webhook

    @router.post(
        "/api/v1/webhooks/network-security",
        dependencies=[Depends(require_webhook_auth)],
    )
    async def network_security_webhook(
        request: Request,
        session: Session = Depends(get_session),
        api: IncidentService = Depends(get_service),
    ) -> JSONResponse:
        raw = await request.body()
        if len(raw) > request.app.state.settings.max_request_bytes:
            raise ApiError(
                "REQUEST_TOO_LARGE",
                "Network security webhook body exceeds configured limit",
            )
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ApiError(
                "WEBHOOK_INVALID",
                "Network security webhook body is not valid JSON",
            ) from exc
        normalized = normalize_network_security_webhook(payload)
        network_service = NetworkSecurityService(session)
        request_id = _request_id(request)
        results: list[dict[str, Any]] = []
        created = 0
        duplicated = 0
        incidents_created = 0
        for item in normalized:
            result = network_service.ingest_event(
                item,
                source="webhook",
                actor="webhook",
                actor_role="system",
                request_id=request_id,
            )
            created += 1 if result["created"] else 0
            duplicated += 1 if result["duplicate"] else 0
            incident_id = result["event"].get("incident_id")
            incident_error: dict[str, Any] | None = None
            if (
                result["created"]
                and item.create_incident
                and item.severity in HIGH_RISK_EVENT_SEVERITIES
            ):
                linked_id, incident_error, incident_created = (
                    _create_incident_for_event(
                        result["event"],
                        api=api,
                        request=request,
                        request_id=request_id,
                        allowed_machine_ids=None,
                        network_service=network_service,
                        actor="webhook",
                        actor_role="system",
                    )
                )
                if linked_id:
                    incident_id = linked_id
                    incidents_created += 1 if incident_created else 0
                if incident_id and incident_error is None:
                    result["event"] = network_service.get_event(
                        str(result["event"]["event_id"])
                    )
            entry = {
                **result,
                "incident_id": incident_id,
                "incident_created": bool(incident_id) and incident_error is None,
            }
            if incident_error is not None:
                entry["incident_error"] = incident_error
            results.append(entry)
        return JSONResponse(
            status_code=201 if created else 200,
            content={
                "source": "network-security",
                "normalized": len(normalized),
                "created": created,
                "deduplicated": duplicated,
                "incidents_created": incidents_created,
                "events": results,
            },
        )

    # ---------------------------------------------------------------- events

    @router.post("/api/v1/network-security/events")
    def create_network_security_event(
        payload: NetworkSecurityEventCreate,
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
        api: IncidentService = Depends(get_service),
    ) -> JSONResponse:
        require_role(principal, "operator")
        scope = _machine_scope(principal)
        if scope is not None:
            if not payload.machine_id:
                raise ApiError(
                    "FORBIDDEN",
                    "Machine-scoped user requires a network event assigned to a machine in scope",
                )
            _require_machine_access(principal, payload.machine_id)
        network_service = NetworkSecurityService(session)
        request_id = _request_id(request)
        result = network_service.ingest_event(
            payload,
            source="manual",
            actor=principal.username,
            actor_role=principal.role,
            request_id=request_id,
        )
        incident_id = result["event"].get("incident_id")
        incident_error: dict[str, Any] | None = None
        incident_created = False
        if (
            result["created"]
            and payload.create_incident
            and payload.severity in HIGH_RISK_EVENT_SEVERITIES
        ):
            linked_id, incident_error, incident_created = _create_incident_for_event(
                result["event"],
                api=api,
                request=request,
                request_id=request_id,
                allowed_machine_ids=scope,
                network_service=network_service,
                actor=principal.username,
                actor_role=principal.role,
            )
            if linked_id:
                incident_id = linked_id
                if incident_error is None:
                    result["event"] = network_service.get_event(
                        str(result["event"]["event_id"])
                    )
        content = {
            **result,
            "incident_id": incident_id,
            "incident_created": bool(incident_created),
        }
        if incident_error is not None:
            content["incident_error"] = incident_error
        return JSONResponse(
            status_code=201 if result["created"] else 200,
            content=content,
        )

    @router.get("/api/v1/network-security/events")
    def list_network_security_events(
        severity: str | None = Query(default=None),
        status: str | None = Query(default=None),
        sensor: str | None = Query(default=None),
        source: str | None = Query(default=None),
        machine_id: str | None = Query(default=None),
        from_time: str | None = Query(default=None, alias="from"),
        to_time: str | None = Query(default=None, alias="to"),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        if machine_id:
            _require_machine_access(principal, machine_id)
        parsed_from = parse_datetime(from_time) if from_time else None
        parsed_to = parse_datetime(to_time) if to_time else None
        return NetworkSecurityService(session).list_events(
            severity=severity,
            status=status,
            sensor=sensor,
            source=source,
            machine_id=machine_id,
            machine_ids=_machine_scope(principal),
            from_time=parsed_from,
            to_time=parsed_to,
            limit=limit,
            offset=offset,
        )

    @router.get("/api/v1/network-security/events/{event_id}")
    def get_network_security_event(
        event_id: str,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        event = NetworkSecurityService(session).get_event(event_id)
        _event_in_scope(principal, event, event_id=event_id)
        return event

    @router.post("/api/v1/network-security/events/{event_id}/status")
    def update_network_security_event_status(
        event_id: str,
        payload: NetworkSecurityEventStatusRequest,
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        network_service = NetworkSecurityService(session)
        event = network_service.get_event(event_id)
        _event_in_scope(principal, event, event_id=event_id)
        return network_service.update_event_status(
            event_id,
            payload,
            actor=principal.username,
            actor_role=principal.role,
            request_id=_request_id(request),
        )

    # ---------------------------------------------------------------- exposure/findings/drift

    @router.get("/api/v1/network-security/exposure")
    def list_network_exposure(
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        return NetworkSecurityService(session).list_exposure(
            machine_ids=_machine_scope(principal),
            limit=limit,
            offset=offset,
        )

    @router.get("/api/v1/network-security/exposure/{machine_id}")
    def get_network_exposure(
        machine_id: str,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        _require_machine_access(principal, machine_id)
        return NetworkSecurityService(session).get_exposure(machine_id)

    @router.get("/api/v1/network-security/findings")
    def list_network_findings(
        machine_id: str | None = Query(default=None),
        severity: str | None = Query(default=None),
        kind: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        if machine_id:
            _require_machine_access(principal, machine_id)
        return NetworkSecurityService(session).list_findings(
            machine_ids=_machine_scope(principal),
            machine_id=machine_id,
            severity=severity,
            kind=kind,
            limit=limit,
            offset=offset,
        )

    @router.get("/api/v1/network-security/machines/{machine_id}/drift")
    def get_network_drift(
        machine_id: str,
        from_snapshot_id: int | None = Query(default=None, ge=1),
        to_snapshot_id: int | None = Query(default=None, ge=1),
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        _require_machine_access(principal, machine_id)
        return NetworkSecurityService(session).get_drift(
            machine_id,
            from_snapshot_id=from_snapshot_id,
            to_snapshot_id=to_snapshot_id,
        )

    # ---------------------------------------------------------------- prevention block list

    @router.post("/api/v1/network-security/blocklist")
    def create_network_block_rule(
        payload: NetworkBlockRuleCreate,
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> JSONResponse:
        require_role(principal, "operator")
        rule = NetworkSecurityService(session).create_block_rule(
            payload,
            actor=principal.username,
            actor_role=principal.role,
            request_id=_request_id(request),
            machine_ids=_machine_scope(principal),
        )
        return JSONResponse(status_code=201, content=rule)

    @router.get("/api/v1/network-security/blocklist")
    def list_network_block_rules(
        status: str | None = Query(default=None),
        indicator: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        return NetworkSecurityService(session).list_block_rules(
            status=status,
            indicator=indicator,
            limit=limit,
            offset=offset,
        )

    @router.get("/api/v1/network-security/blocklist/{rule_id}")
    def get_network_block_rule(
        rule_id: str,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        return NetworkSecurityService(session).get_block_rule(rule_id)

    @router.post("/api/v1/network-security/blocklist/{rule_id}/approve")
    def approve_network_block_rule(
        rule_id: str,
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        require_role(principal, "admin")
        return NetworkSecurityService(session).approve_block_rule(
            rule_id,
            actor=principal.username,
            actor_role=principal.role,
            request_id=_request_id(request),
        )

    @router.post("/api/v1/network-security/blocklist/{rule_id}/revoke")
    def revoke_network_block_rule(
        rule_id: str,
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        require_role(principal, "admin")
        return NetworkSecurityService(session).revoke_block_rule(
            rule_id,
            actor=principal.username,
            actor_role=principal.role,
            request_id=_request_id(request),
        )

    # ---------------------------------------------------------------- overview

    @router.get("/api/v1/network-security/overview")
    def network_security_overview(
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        return NetworkSecurityService(session).overview(
            machine_ids=_machine_scope(principal)
        )

    # ---------------------------------------------------------------- collected attack stats

    @router.post("/api/v1/machines/{machine_id}/network-attacks")
    def record_machine_network_attacks(
        machine_id: str,
        payload: NetworkAttackReportCreate,
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> JSONResponse:
        require_role(principal, "operator")
        _require_machine_access(principal, machine_id)
        result = NetworkSecurityService(session).record_attack_report(
            machine_id,
            payload,
            actor=principal.username,
            actor_role=principal.role,
            request_id=_request_id(request),
        )
        created = bool(result.get("daily_created") or result.get("events_created"))
        return JSONResponse(status_code=201 if created else 200, content=result)

    @router.get("/api/v1/machines/{machine_id}/network-attacks")
    def get_machine_network_attacks(
        machine_id: str,
        days: int = Query(default=7, ge=1, le=31),
        limit: int = Query(default=200, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        _require_machine_access(principal, machine_id)
        return NetworkSecurityService(session).list_attack_stats(
            machine_ids=_machine_scope(principal),
            machine_id=machine_id,
            days=days,
            limit=limit,
            offset=offset,
        )

    @router.get("/api/v1/network-security/attacks")
    def list_network_attack_stats(
        machine_id: str | None = Query(default=None),
        days: int = Query(default=7, ge=1, le=31),
        limit: int = Query(default=200, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        if machine_id:
            _require_machine_access(principal, machine_id)
        return NetworkSecurityService(session).list_attack_stats(
            machine_ids=_machine_scope(principal),
            machine_id=machine_id,
            days=days,
            limit=limit,
            offset=offset,
        )

    return router
