"""Maintenance/silence window management for alert suppression."""

from __future__ import annotations

import secrets
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from aiops.domain.errors import ApiError
from aiops.infrastructure.persistence.models import MaintenanceWindow
from aiops.contracts.schemas import MaintenanceWindowCreate
from aiops.infrastructure.security import isoformat_z, utcnow


class MaintenanceWindowService:
    def __init__(self, session: Session) -> None:
        self.session = session

    @staticmethod
    def to_dict(window: MaintenanceWindow) -> dict[str, Any]:
        return {
            "window_id": window.window_id,
            "name": window.name,
            "machine_id": window.machine_id,
            "service": window.service,
            "alert_name": window.alert_name,
            "starts_at": isoformat_z(window.starts_at),
            "ends_at": isoformat_z(window.ends_at),
            "reason": window.reason,
            "created_by": window.created_by,
            "active": bool(window.active),
            "created_at": isoformat_z(window.created_at),
        }

    def create_window(
        self, request: MaintenanceWindowCreate, *, actor: str
    ) -> dict[str, Any]:
        now = utcnow()
        window = MaintenanceWindow(
            window_id=f"MW-{now.year}-{secrets.token_hex(5).upper()}",
            name=request.name,
            machine_id=request.machine_id,
            service=request.service,
            alert_name=request.alert_name,
            starts_at=request.starts_at,
            ends_at=request.ends_at,
            reason=request.reason,
            created_by=actor[:128],
            active=request.active,
            created_at=now,
        )
        self.session.add(window)
        self.session.commit()
        return self.to_dict(window)

    def list_windows(
        self,
        *,
        active_only: bool = False,
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        query = select(MaintenanceWindow)
        if active_only:
            query = query.where(MaintenanceWindow.active.is_(True))
        rows = self.session.scalars(
            query.order_by(MaintenanceWindow.starts_at.desc())
            .limit(limit)
            .offset(offset)
        ).all()
        return {
            "items": [self.to_dict(row) for row in rows],
            "limit": limit,
            "offset": offset,
        }

    def deactivate_window(self, window_id: str) -> dict[str, Any]:
        window = self.session.scalar(
            select(MaintenanceWindow).where(MaintenanceWindow.window_id == window_id)
        )
        if window is None:
            raise ApiError(
                "MAINTENANCE_WINDOW_NOT_FOUND",
                f"Maintenance window not found: {window_id}",
            )
        window.active = False
        self.session.commit()
        return self.to_dict(window)
