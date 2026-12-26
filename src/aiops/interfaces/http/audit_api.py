"""Audit event query API router."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy.orm import Session

from aiops.domain.errors import ApiError
from aiops.application.identity import Principal
from aiops.application.platform_audit import list_platform_events
from aiops.application.services.service import IncidentService


def build_audit_router(
    *,
    authenticate,
    require_role,
    get_service,
    get_session,
    _machine_scope,
) -> APIRouter:
    router = APIRouter()
    @router.get("/api/v1/audit/events")
    def audit_events(
        principal: Principal = Depends(authenticate),
        incident_id: str | None = Query(default=None),
        operator: str | None = Query(default=None),
        event_type: str | None = Query(default=None),
        stage: str | None = Query(default=None),
        machine_id: str | None = Query(default=None),
        from_time: datetime | None = Query(default=None, alias="from"),
        to_time: datetime | None = Query(default=None, alias="to"),
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        format: str = Query(default="json"),
        api: IncidentService = Depends(get_service),
    ) -> Any:
        scope = _machine_scope(principal)
        if machine_id and scope is not None and machine_id not in scope:
            raise ApiError(
                "FORBIDDEN",
                "Machine is outside the user's machine scope",
                details={"machine_id": machine_id},
            )
        result = api.list_audit(
            incident_id=incident_id,
            operator=operator,
            event_type=event_type,
            stage=stage,
            machine_id=machine_id,
            machine_ids=scope,
            from_time=from_time,
            to_time=to_time,
            limit=limit,
            offset=offset,
        )
        if format.lower() == "jsonl":
            lines = "\n".join(
                json.dumps(item, ensure_ascii=False, separators=(",", ":"))
                for item in result["items"]
            )
            if lines:
                lines += "\n"
            return Response(content=lines, media_type="application/x-ndjson")
        return result

    @router.get("/api/v1/audit/platform")
    def platform_audit_events(
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
        actor: str | None = Query(default=None),
        action: str | None = Query(default=None),
        resource_type: str | None = Query(default=None),
        resource_id: str | None = Query(default=None),
        from_time: datetime | None = Query(default=None, alias="from"),
        to_time: datetime | None = Query(default=None, alias="to"),
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        require_role(principal, "admin")
        return list_platform_events(
            session,
            actor=actor,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            from_time=from_time,
            to_time=to_time,
            limit=limit,
            offset=offset,
        )


    return router
