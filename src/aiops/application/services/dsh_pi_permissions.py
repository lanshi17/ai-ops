"""Incident service mixin for dsh-pi permission mode and approvals."""

from __future__ import annotations

from aiops.application.services.common import (
    Any,
    ApiError,
    Incident,
    IncidentEvent,
    as_utc,
    func,
    isoformat_z,
    redact_text,
    select,
    timedelta,
    utcnow,
    uuid,
)
from aiops.domain.dsh_pi import (
    DEFAULT_DSH_PI_PERMISSION_MODE,
    DSH_PI_PERMISSION_MODES,
    normalize_dsh_pi_permission_mode,
)
from aiops.infrastructure.persistence.models_core import DshPiPermissionRequest
from aiops.domain.state_machine import CLOSED, SUPPRESSED


class IncidentDshPiPermissionMixin:
    @staticmethod
    def permission_request_to_dict(
        request: DshPiPermissionRequest,
    ) -> dict[str, Any]:
        return {
            "request_id": request.request_id,
            "incident_id": request.incident_id,
            "session_id": request.session_id,
            "tool_name": request.tool_name,
            "call_id": request.call_id,
            "reason": request.reason,
            "status": request.status,
            "operator": request.operator,
            "created_at": isoformat_z(request.created_at),
            "decided_at": isoformat_z(request.decided_at),
            "expires_at": isoformat_z(request.expires_at),
        }

    def _dsh_pi_permission_request(
        self, incident_id: str, request_id: str
    ) -> DshPiPermissionRequest:
        row = self.session.scalar(
            select(DshPiPermissionRequest).where(
                DshPiPermissionRequest.incident_id == incident_id,
                DshPiPermissionRequest.request_id == request_id,
            )
        )
        if row is None:
            raise ApiError(
                "NOT_FOUND",
                f"dsh-pi permission request not found: {request_id}",
            )
        return row

    def set_dsh_pi_permission_mode(
        self,
        incident_id: str,
        permission_mode: str,
        *,
        actor: str = "system",
        request_id: str | None = None,
    ) -> dict[str, Any]:
        incident = self._get_incident(incident_id)
        if incident.status in {CLOSED, SUPPRESSED}:
            raise ApiError(
                "INVALID_STATE_TRANSITION",
                "Incident is terminal; dsh-pi permission mode cannot be changed",
            )
        if permission_mode not in DSH_PI_PERMISSION_MODES:
            raise ApiError(
                "VALIDATION_ERROR",
                f"Unsupported dsh-pi permission mode: {permission_mode}",
            )
        previous = normalize_dsh_pi_permission_mode(
            incident.dsh_pi_permission_mode
        )
        if previous == permission_mode:
            payload = self.incident_to_dict(incident)
            payload["event"] = None
            payload["idempotent"] = True
            return payload
        incident.dsh_pi_permission_mode = permission_mode
        incident.updated_at = utcnow()
        event = self._add_event(
            incident,
            "dsh_pi_permission_mode_changed",
            stage="ai",
            input_data={"previous_mode": previous},
            output_data={"permission_mode": permission_mode},
            operator=actor or "system",
            request_id=request_id,
        )
        self.session.commit()
        payload = self.incident_to_dict(incident)
        payload["event"] = self.event_to_dict(event)
        payload["idempotent"] = False
        return payload

    def list_dsh_pi_permission_requests(
        self,
        incident_id: str,
        *,
        status: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        incident = self._get_incident(incident_id)
        limit = max(1, min(int(limit), 100))
        offset = max(0, int(offset))
        conditions = [
            DshPiPermissionRequest.incident_id == incident.incident_id
        ]
        if status:
            conditions.append(DshPiPermissionRequest.status == status.strip())
        count_stmt = select(func.count()).select_from(DshPiPermissionRequest).where(
            *conditions
        )
        total = int(self.session.scalar(count_stmt) or 0)
        rows = self.session.scalars(
            select(DshPiPermissionRequest)
            .where(*conditions)
            .order_by(
                DshPiPermissionRequest.created_at.desc(),
                DshPiPermissionRequest.id.desc(),
            )
            .offset(offset)
            .limit(limit)
        ).all()
        items = [self.permission_request_to_dict(row) for row in rows]
        return {
            "incident_id": incident.incident_id,
            "items": items,
            "requests": items,
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    def get_dsh_pi_permission_request(
        self, incident_id: str, request_id: str
    ) -> dict[str, Any]:
        self._get_incident(incident_id)
        row = self._dsh_pi_permission_request(incident_id, request_id)
        return self.permission_request_to_dict(row)

    def create_dsh_pi_permission_request(
        self,
        incident_id: str,
        *,
        request_id: str | None,
        session_id: str | None,
        tool_name: str,
        call_id: str | None,
        reason: str | None,
        ttl_seconds: int = 600,
        actor: str = "system",
    ) -> dict[str, Any]:
        incident = self._get_incident(incident_id)
        if incident.status in {CLOSED, SUPPRESSED}:
            raise ApiError(
                "INVALID_STATE_TRANSITION",
                "Incident is terminal; dsh-pi permission approval is unavailable",
            )
        clean_request_id = (
            redact_text(str(request_id).strip(), max_length=80)
            if request_id
            else ""
        )
        if clean_request_id:
            existing = self.session.scalar(
                select(DshPiPermissionRequest).where(
                    DshPiPermissionRequest.request_id == clean_request_id
                )
            )
            if existing is not None:
                if existing.incident_id != incident.incident_id:
                    raise ApiError(
                        "CONFLICT",
                        "dsh-pi permission request belongs to another incident",
                    )
                payload = self.permission_request_to_dict(existing)
                payload["idempotent"] = True
                return payload
        else:
            clean_request_id = f"perm-{uuid.uuid4().hex[:16]}"
        now = utcnow()
        row = DshPiPermissionRequest(
            request_id=clean_request_id,
            incident_id=incident.incident_id,
            session_id=redact_text(str(session_id), max_length=128)
            if session_id
            else None,
            tool_name=redact_text(str(tool_name), max_length=128) or "unknown",
            call_id=redact_text(str(call_id), max_length=128) if call_id else None,
            reason=redact_text(str(reason), max_length=2000) if reason else None,
            status="pending",
            created_at=now,
            expires_at=now + timedelta(seconds=int(ttl_seconds)),
        )
        self.session.add(row)
        self.session.flush()
        self._add_event(
            incident,
            "dsh_pi_permission_requested",
            stage="ai",
            input_data={
                "request_id": row.request_id,
                "session_id": row.session_id,
                "tool_name": row.tool_name,
                "call_id": row.call_id,
            },
            output_data={
                "status": row.status,
                "reason": row.reason,
                "expires_at": isoformat_z(row.expires_at),
            },
            operator=actor or "system",
            request_id=row.request_id,
        )
        self.session.commit()
        payload = self.permission_request_to_dict(row)
        payload["idempotent"] = False
        return payload

    def decide_dsh_pi_permission_request(
        self,
        incident_id: str,
        request_id: str,
        *,
        decision: str,
        actor: str = "system",
    ) -> dict[str, Any]:
        if decision not in {"approved", "rejected", "cancelled"}:
            raise ApiError("VALIDATION_ERROR", "Invalid dsh-pi permission decision")
        incident = self._get_incident(incident_id)
        row = self._dsh_pi_permission_request(incident_id, request_id)
        if row.status != "pending":
            if row.status == decision:
                payload = self.permission_request_to_dict(row)
                payload["idempotent"] = True
                return payload
            raise ApiError(
                "CONFLICT",
                f"dsh-pi permission request already decided: {row.status}",
            )
        now = utcnow()
        if row.expires_at is not None and as_utc(row.expires_at) <= now:
            row.status = "expired"
            row.decided_at = now
            row.operator = actor or "system"
            self._add_event(
                incident,
                "dsh_pi_permission_decided",
                stage="ai",
                input_data={"request_id": row.request_id},
                output_data={"status": "expired", "tool_name": row.tool_name},
                operator=row.operator,
                request_id=row.request_id,
            )
            self.session.commit()
            raise ApiError(
                "CONFLICT", "dsh-pi permission request expired"
            )
        row.status = decision
        row.operator = actor or "system"
        row.decided_at = now
        event = self._add_event(
            incident,
            "dsh_pi_permission_decided",
            stage="ai",
            input_data={
                "request_id": row.request_id,
                "session_id": row.session_id,
                "tool_name": row.tool_name,
                "call_id": row.call_id,
            },
            output_data={
                "status": row.status,
                "operator": row.operator,
                "reason": row.reason,
            },
            operator=row.operator,
            request_id=row.request_id,
        )
        self.session.commit()
        payload = self.permission_request_to_dict(row)
        payload["event"] = self.event_to_dict(event)
        payload["idempotent"] = False
        return payload
