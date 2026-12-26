"""Secret reference metadata registry and break-glass access auditing."""

from __future__ import annotations

import secrets
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from aiops.infrastructure.config import Settings
from aiops.domain.errors import ApiError
from aiops.application.machines import MachineService
from aiops.application.metrics import Metrics
from aiops.infrastructure.persistence.models import BreakGlassGrant, SecretReference
from aiops.application.platform_audit import record_platform_event
from aiops.contracts.schemas import BreakGlassCreate, SecretReferenceCreate
from aiops.infrastructure.security import as_utc, isoformat_z, redact_text, utcnow


class SecretReferenceService:
    def __init__(
        self,
        session: Session,
        settings: Settings,
        *,
        metrics: Metrics | None = None,
    ) -> None:
        self.session = session
        self.settings = settings
        self.metrics = metrics or Metrics()

    @staticmethod
    def to_dict(reference: SecretReference) -> dict[str, Any]:
        return {
            "ref_id": reference.ref_id,
            "name": reference.name,
            "backend": reference.backend,
            "owner": reference.owner,
            "description": reference.description,
            "expires_at": isoformat_z(reference.expires_at),
            "rotation_due_at": isoformat_z(reference.rotation_due_at),
            "active": bool(reference.active),
            "created_by": reference.created_by,
            "created_at": isoformat_z(reference.created_at),
            "updated_at": isoformat_z(reference.updated_at),
            "value_stored": False,
        }

    def create_reference(
        self,
        request: SecretReferenceCreate,
        *,
        actor: str,
        actor_role: str,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        existing = self.session.scalar(
            select(SecretReference).where(SecretReference.name == request.name)
        )
        if existing is not None:
            raise ApiError("CONFLICT", f"Secret reference already exists: {request.name}")
        now = utcnow()
        reference = SecretReference(
            ref_id=f"SEC-{now.year}-{secrets.token_hex(5).upper()}",
            name=request.name,
            backend=request.backend,
            owner=request.owner,
            description=request.description,
            expires_at=request.expires_at,
            rotation_due_at=request.rotation_due_at,
            active=request.active,
            created_by=actor[:128],
            created_at=now,
            updated_at=now,
        )
        self.session.add(reference)
        self.session.flush()
        record_platform_event(
            self.session,
            actor=actor,
            actor_role=actor_role,
            action="secret_reference_created",
            resource_type="secret_reference",
            resource_id=reference.ref_id,
            details={
                "name": reference.name,
                "backend": reference.backend,
                "owner": reference.owner,
                "expires_at": isoformat_z(reference.expires_at),
                "rotation_due_at": isoformat_z(reference.rotation_due_at),
            },
            request_id=request_id,
        )
        self.session.commit()
        self.metrics.inc("aiops_secret_references_total", backend=reference.backend)
        return self.to_dict(reference)

    def list_references(self, *, active: bool | None = None) -> dict[str, Any]:
        query = select(SecretReference)
        if active is not None:
            query = query.where(SecretReference.active.is_(active))
        rows = self.session.scalars(
            query.order_by(SecretReference.name)
        ).all()
        return {"items": [self.to_dict(row) for row in rows], "total": len(rows)}

    def deactivate_reference(
        self,
        ref_id: str,
        *,
        actor: str,
        actor_role: str,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        reference = self.session.scalar(
            select(SecretReference).where(SecretReference.ref_id == ref_id)
        )
        if reference is None:
            raise ApiError("NOT_FOUND", f"Secret reference not found: {ref_id}")
        reference.active = False
        reference.updated_at = utcnow()
        record_platform_event(
            self.session,
            actor=actor,
            actor_role=actor_role,
            action="secret_reference_deactivated",
            resource_type="secret_reference",
            resource_id=reference.ref_id,
            details={"name": reference.name},
            request_id=request_id,
        )
        self.session.commit()
        return self.to_dict(reference)


class BreakGlassService:
    def __init__(
        self,
        session: Session,
        settings: Settings,
        *,
        metrics: Metrics | None = None,
    ) -> None:
        self.session = session
        self.settings = settings
        self.metrics = metrics or Metrics()

    @staticmethod
    def to_dict(grant: BreakGlassGrant) -> dict[str, Any]:
        return {
            "grant_id": grant.grant_id,
            "machine_id": grant.machine_id,
            "action": grant.action,
            "justification": grant.justification,
            "status": grant.status,
            "requested_by": grant.requested_by,
            "approved_by": grant.approved_by,
            "requested_at": isoformat_z(grant.requested_at),
            "decided_at": isoformat_z(grant.decided_at),
            "expires_at": isoformat_z(grant.expires_at),
            "used_at": isoformat_z(grant.used_at),
        }

    def _get_grant(self, grant_id: str) -> BreakGlassGrant:
        grant = self.session.scalar(
            select(BreakGlassGrant).where(BreakGlassGrant.grant_id == grant_id)
        )
        if grant is None:
            raise ApiError("NOT_FOUND", f"Break-glass grant not found: {grant_id}")
        return grant

    def request_grant(
        self,
        request: BreakGlassCreate,
        *,
        actor: str,
        actor_role: str,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        now = utcnow()
        if request.expires_at <= now:
            raise ApiError("VALIDATION_ERROR", "Break-glass expiry must be in the future")
        if request.machine_id:
            MachineService(
                self.session,
                offline_seconds=self.settings.machine_offline_seconds,
            ).get_machine(request.machine_id)
        grant = BreakGlassGrant(
            grant_id=f"BG-{now.year}-{secrets.token_hex(5).upper()}",
            machine_id=request.machine_id,
            action=request.action,
            justification=redact_text(request.justification, max_length=2000),
            status="pending",
            requested_by=actor[:128],
            requested_at=now,
            expires_at=request.expires_at,
        )
        self.session.add(grant)
        self.session.flush()
        record_platform_event(
            self.session,
            actor=actor,
            actor_role=actor_role,
            action="break_glass_requested",
            resource_type="break_glass",
            resource_id=grant.grant_id,
            details={
                "machine_id": grant.machine_id,
                "action": grant.action,
                "expires_at": isoformat_z(grant.expires_at),
            },
            request_id=request_id,
        )
        self.session.commit()
        self.metrics.inc("aiops_break_glass_requested_total")
        return self.to_dict(grant)

    def approve_grant(
        self,
        grant_id: str,
        *,
        actor: str,
        actor_role: str,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        grant = self._get_grant(grant_id)
        now = utcnow()
        if grant.status != "pending":
            raise ApiError("INVALID_STATE_TRANSITION", f"Grant is {grant.status}")
        if as_utc(grant.expires_at) <= now:
            grant.status = "expired"
            self.session.commit()
            raise ApiError("APPROVAL_EXPIRED", "Break-glass request has expired")
        if grant.requested_by == actor:
            raise ApiError(
                "FORBIDDEN",
                "Break-glass approval requires a different approver",
            )
        grant.status = "approved"
        grant.approved_by = actor[:128]
        grant.decided_at = now
        record_platform_event(
            self.session,
            actor=actor,
            actor_role=actor_role,
            action="break_glass_approved",
            resource_type="break_glass",
            resource_id=grant.grant_id,
            details={"requested_by": grant.requested_by},
            request_id=request_id,
        )
        self.session.commit()
        self.metrics.inc("aiops_break_glass_approved_total")
        return self.to_dict(grant)

    def use_grant(
        self,
        grant_id: str,
        *,
        actor: str,
        actor_role: str,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        grant = self._get_grant(grant_id)
        now = utcnow()
        if grant.status != "approved":
            raise ApiError("INVALID_STATE_TRANSITION", f"Grant is {grant.status}")
        if as_utc(grant.expires_at) <= now:
            grant.status = "expired"
            self.session.commit()
            raise ApiError("APPROVAL_EXPIRED", "Break-glass grant has expired")
        grant.status = "used"
        grant.used_at = now
        record_platform_event(
            self.session,
            actor=actor,
            actor_role=actor_role,
            action="break_glass_used",
            resource_type="break_glass",
            resource_id=grant.grant_id,
            details={"approved_by": grant.approved_by},
            request_id=request_id,
        )
        self.session.commit()
        self.metrics.inc("aiops_break_glass_used_total")
        return self.to_dict(grant)

    def revoke_grant(
        self,
        grant_id: str,
        *,
        actor: str,
        actor_role: str,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        grant = self._get_grant(grant_id)
        grant.status = "revoked"
        grant.decided_at = utcnow()
        record_platform_event(
            self.session,
            actor=actor,
            actor_role=actor_role,
            action="break_glass_revoked",
            resource_type="break_glass",
            resource_id=grant.grant_id,
            details={"requested_by": grant.requested_by},
            request_id=request_id,
        )
        self.session.commit()
        return self.to_dict(grant)

    def list_grants(self, *, status: str | None = None) -> dict[str, Any]:
        query = select(BreakGlassGrant)
        if status:
            query = query.where(BreakGlassGrant.status == status)
        rows = self.session.scalars(
            query.order_by(BreakGlassGrant.requested_at.desc())
        ).all()
        return {"items": [self.to_dict(row) for row in rows], "total": len(rows)}
