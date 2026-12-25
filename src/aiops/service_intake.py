"""IncidentService domain mixin: service_intake.py."""

from __future__ import annotations

from .service_common import (
    hashlib,
    logging,
    secrets,
    uuid,
    datetime,
    timedelta,
    Any,
    httpx,
    func,
    select,
    update,
    IntegrityError,
    Session,
    ActionRegistry,
    build_default_registry,
    PolicyResult,
    review_ai_output,
    CallbackEnvelope,
    Settings,
    ApiError,
    JobService,
    MachineService,
    Metrics,
    CallbackDelivery,
    IdempotencyRecord,
    Incident,
    IncidentApproval,
    IncidentEvent,
    Job,
    Machine,
    MaintenanceWindow,
    match_runbook_rule,
    load_runbook_rules,
    safe_rule_error,
    validate_runbook_action,
    AckRequest,
    ApprovalCreateRequest,
    ApproveRequest,
    BindNotificationActionRequest,
    ExecutionReport,
    HealthCheckReport,
    IncidentCreate,
    RejectRequest,
    ResolveRequest,
    TriageGuidanceRequest,
    TransitionRequest,
    as_utc,
    canonical_json,
    isoformat_z,
    normalize_params_hash,
    params_hash,
    redact_data,
    redact_text,
    utcnow,
    AI_ANALYZING,
    AWAITING_HUMAN,
    CLOSED,
    ESCALATED,
    FAILED,
    RECEIVED,
    REMEDIATING,
    SUPPRESSED,
    VERIFYING,
    is_terminal,
    validate_transition,
    UNBOUND_PARAMS_HASH,
    DEFAULT_APPROVAL_TTL,
    ACTIVE_INCIDENT_STATUSES,
    logger,
    STAGE_BY_STATUS,
    _json_safe,
)


class IncidentIntakeMixin:
    @staticmethod
    def _window_to_dict(window: MaintenanceWindow) -> dict[str, Any]:
        return {
            "window_id": window.window_id,
            "name": window.name,
            "machine_id": window.machine_id,
            "service": window.service,
            "alert_name": window.alert_name,
            "starts_at": isoformat_z(window.starts_at),
            "ends_at": isoformat_z(window.ends_at),
            "reason": window.reason,
            "active": bool(window.active),
        }

    def _matching_maintenance_window(
        self,
        data: IncidentCreate,
        *,
        machine_id: str | None,
        reference_time: datetime,
    ) -> MaintenanceWindow | None:
        alert = data.alert if isinstance(data.alert, dict) else {}
        alert_name = alert.get("alert_name")
        windows = self.session.scalars(
            select(MaintenanceWindow).where(
                MaintenanceWindow.active.is_(True),
                MaintenanceWindow.starts_at <= reference_time,
                MaintenanceWindow.ends_at >= reference_time,
            )
        ).all()
        for window in windows:
            if window.machine_id and window.machine_id != machine_id:
                continue
            if window.service and window.service != data.service:
                continue
            if window.alert_name and window.alert_name != alert_name:
                continue
            return window
        return None

    def _route_runbook(
        self,
        incident: Incident,
        data: IncidentCreate,
        *,
        request_id: str | None,
    ) -> dict[str, Any] | None:
        if not self.settings.runbook_rules_path:
            return None
        try:
            rules = load_runbook_rules(self.settings.runbook_rules_path)
        except Exception as exc:  # noqa: BLE001 - bad rule files must not block intake
            logger.warning("runbook_rules_load_failed error=%s", safe_rule_error(exc))
            return None
        alert = data.alert if isinstance(data.alert, dict) else {}
        rule = match_runbook_rule(
            rules,
            source=data.source,
            service=data.service,
            target=data.target,
            severity=data.severity,
            machine_id=incident.machine_id,
            alert=alert,
        )
        if rule is None:
            return None
        registry = self.registry or build_default_registry(self.settings)
        definition = validate_runbook_action(rule, registry)
        if definition is None:
            logger.info(
                "runbook_rule_skipped rule=%s action=%s reason=not_auto_executable",
                rule.get("name"),
                rule.get("action"),
            )
            return None
        params = rule.get("params") if isinstance(rule.get("params"), dict) else {}
        target = rule.get("target") or incident.machine_id or incident.target
        try:
            self._apply_transition(
                incident,
                REMEDIATING,
                operator="system",
                request_id=request_id,
                details={
                    "runbook_rule": rule.get("name"),
                    "action": definition.name,
                },
                event_type="status_transition",
            )
        except ApiError:
            return None
        job_service = JobService(self.session, self.settings, metrics=self.metrics)
        return job_service.create_job(
            action=definition.name,
            target=target,
            params=params,
            incident_id=incident.incident_id,
            source="runbook",
            requested_by="system",
            risk_level=definition.risk_level,
            idempotency_key=f"runbook:{incident.incident_id}",
        )

    def create_incident(
        self,
        data: IncidentCreate,
        *,
        request_id: str | None = None,
        allowed_machine_ids: frozenset[str] | None = None,
    ) -> tuple[dict[str, Any], int]:
        alert = data.alert if isinstance(data.alert, dict) else {}
        alert_status = str(alert.get("status") or "firing").strip().lower()
        if alert_status == "resolved":
            response = self.resolve_alert(data, request_id=request_id)
            self.session.commit()
            return response, 200
        machine_id = self._resolve_machine_id(
            data, allowed_machine_ids=allowed_machine_ids
        )
        existing = self.session.scalar(
            select(Incident).where(
                Incident.source == data.source,
                Incident.fingerprint == data.fingerprint,
                Incident.status.in_(ACTIVE_INCIDENT_STATUSES),
            )
        )
        if existing is not None:
            response = self._deduplicate(existing, data, request_id=request_id)
            self.session.commit()
            return response, 200
        now = utcnow()
        window = self._matching_maintenance_window(
            data, machine_id=machine_id, reference_time=now
        )
        if window is not None:
            existing_suppressed = self.session.scalar(
                select(Incident)
                .where(
                    Incident.source == data.source,
                    Incident.fingerprint == data.fingerprint,
                    Incident.status == SUPPRESSED,
                    Incident.created_at >= as_utc(window.starts_at),
                    Incident.created_at <= as_utc(window.ends_at),
                )
                .order_by(Incident.created_at.desc())
            )
            if existing_suppressed is not None:
                response = self._deduplicate(
                    existing_suppressed, data, request_id=request_id
                )
                response["suppressed"] = True
                response["maintenance_window"] = self._window_to_dict(window)
                self.session.commit()
                return response, 200
            incident = Incident(
                incident_id=f"INC-{now.year}-{uuid.uuid4().hex[:10].upper()}",
                source=data.source,
                fingerprint=data.fingerprint,
                service=data.service,
                target=data.target,
                machine_id=machine_id,
                severity=data.severity,
                status=SUPPRESSED,
                alert=data.alert,
                occurred_at=data.occurred_at or now,
                created_at=now,
                updated_at=now,
                dedup_count=0,
            )
            self.session.add(incident)
            try:
                self.session.flush()
            except IntegrityError:
                self.session.rollback()
                fallback = self.session.scalar(
                    select(Incident).where(
                        Incident.source == data.source,
                        Incident.fingerprint == data.fingerprint,
                        Incident.status.in_(ACTIVE_INCIDENT_STATUSES),
                    )
                )
                if fallback is not None:
                    response = self._deduplicate(fallback, data, request_id=request_id)
                    self.session.commit()
                    return response, 200
                raise
            self._add_event(
                incident,
                "incident_suppressed",
                stage="suppression",
                input_data={
                    "source": data.source,
                    "fingerprint": data.fingerprint,
                    "window_id": window.window_id,
                },
                output_data={"status": SUPPRESSED, "window_id": window.window_id},
                operator="system",
                request_id=request_id,
                created_at=now,
            )
            response = self.incident_to_dict(incident)
            response.update(
                {
                    "duplicate": False,
                    "deduplicated": False,
                    "suppressed": True,
                    "maintenance_window": self._window_to_dict(window),
                    "idempotent": False,
                }
            )
            self.metrics.inc("aiops_incidents_suppressed_total")
            self.session.commit()
            return response, 200
        incident = Incident(
            incident_id=f"INC-{now.year}-{uuid.uuid4().hex[:10].upper()}",
            source=data.source,
            fingerprint=data.fingerprint,
            service=data.service,
            target=data.target,
            machine_id=machine_id,
            severity=data.severity,
            status=RECEIVED,
            alert=data.alert,
            occurred_at=data.occurred_at or now,
            created_at=now,
            updated_at=now,
            dedup_count=0,
        )
        self.session.add(incident)
        try:
            self.session.flush()
        except IntegrityError:
            self.session.rollback()
            existing = self.session.scalar(
                select(Incident).where(
                    Incident.source == data.source,
                    Incident.fingerprint == data.fingerprint,
                    Incident.status.in_(ACTIVE_INCIDENT_STATUSES),
                )
            )
            if existing is None:
                raise
            response = self._deduplicate(existing, data, request_id=request_id)
            self.session.commit()
            return response, 200
        self._add_event(
            incident,
            "incident_created",
            stage="intake",
            input_data={
                "source": data.source,
                "fingerprint": data.fingerprint,
                "machine_id": machine_id,
            },
            output_data={"status": RECEIVED},
            operator="system",
            request_id=request_id,
            created_at=now,
        )
        response = self.incident_to_dict(incident)
        response.update({"duplicate": False, "deduplicated": False, "idempotent": False})
        runbook_job = self._route_runbook(incident, data, request_id=request_id)
        if runbook_job is not None:
            response["job"] = runbook_job
            response["status"] = incident.status
            response["runbook_routed"] = True
        self.metrics.inc("aiops_incidents_received_total", source=data.source)
        if data.occurred_at is not None:
            self.metrics.observe(
                "aiops_incident_detection_seconds",
                max(0.0, (now - as_utc(data.occurred_at)).total_seconds()),
                source=data.source,
            )
        self.session.commit()
        return response, 201

    def resolve_alert(
        self,
        data: IncidentCreate,
        *,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        now = utcnow()
        incident = self.session.scalar(
            select(Incident)
            .where(
                Incident.source == data.source,
                Incident.fingerprint == data.fingerprint,
                Incident.status.in_(ACTIVE_INCIDENT_STATUSES),
            )
            .order_by(Incident.created_at.desc())
        )
        if incident is None:
            self.metrics.inc("aiops_alert_resolved_total", outcome="ignored")
            return {
                "resolved": True,
                "closed": False,
                "source": data.source,
                "fingerprint": data.fingerprint,
                "incident": None,
                "duplicate": False,
                "deduplicated": False,
                "idempotent": False,
            }
        resolution = {
            "summary": "alert resolved by monitoring source",
            "auto_recovered": True,
            "source": data.source,
            "resolved_at": isoformat_z(now),
            "request_id": request_id,
        }
        incident.resolution = resolution
        event = self._apply_transition(
            incident,
            CLOSED,
            operator="system",
            request_id=request_id,
            details={"reason": "monitoring source resolved alert", "source": data.source},
            output={"resolution": resolution},
            event_type="incident_auto_resolved",
        )
        self.session.execute(
            update(Job)
            .where(
                Job.incident_id == incident.incident_id,
                Job.status.in_(("QUEUED", "CLAIMED", "RUNNING")),
            )
            .values(
                status="CANCELED",
                error={"reason": "alert resolved"},
                lease_token_hash=None,
                lease_expires_at=None,
                finished_at=now,
                updated_at=now,
            )
        )
        response = self.incident_to_dict(incident)
        response.update(
            {
                "resolved": True,
                "closed": True,
                "event": self.event_to_dict(event),
                "duplicate": False,
                "deduplicated": False,
                "idempotent": False,
            }
        )
        self.metrics.inc("aiops_alert_resolved_total", outcome="closed")
        self.metrics.inc("aiops_incidents_closed_total", outcome="auto_recovered")
        return response

    def _deduplicate(
        self, incident: Incident, data: IncidentCreate, *, request_id: str | None
    ) -> dict[str, Any]:
        now = utcnow()
        self.session.execute(
            update(Incident)
            .where(Incident.incident_id == incident.incident_id)
            .values(
                dedup_count=Incident.dedup_count + 1,
                updated_at=now,
            )
        )
        self.session.flush()
        self.session.refresh(incident)
        self._add_event(
            incident,
            "duplicate_received",
            stage="dedup",
            input_data={
                "source": data.source,
                "fingerprint": data.fingerprint,
                "occurred_at": isoformat_z(data.occurred_at),
            },
            output_data={
                "duplicate_count": incident.dedup_count,
                "status": incident.status,
                "dangerous_action_executed": False,
            },
            operator="system",
            request_id=request_id,
            created_at=now,
        )
        response = self.incident_to_dict(incident)
        response.update({"duplicate": True, "deduplicated": True, "idempotent": False})
        self.metrics.inc("aiops_incidents_deduplicated_total", source=data.source)
        return response

    def list_incidents(
        self,
        *,
        service: str | None = None,
        severity: str | None = None,
        status: str | None = None,
        fingerprint: str | None = None,
        source: str | None = None,
        machine_id: str | None = None,
        machine_ids: frozenset[str] | set[str] | None = None,
        from_time: datetime | None = None,
        to_time: datetime | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        statement = select(Incident)
        count_stmt = select(func.count()).select_from(Incident)
        conditions = []
        if service:
            conditions.append(Incident.service == service)
        if severity:
            conditions.append(Incident.severity == severity.lower())
        if status:
            conditions.append(Incident.status == status.upper())
        if fingerprint:
            conditions.append(Incident.fingerprint == fingerprint)
        if source:
            conditions.append(Incident.source == source.lower())
        if machine_id:
            conditions.append(Incident.machine_id == machine_id)
        if machine_ids is not None:
            conditions.append(Incident.machine_id.in_(sorted(machine_ids)))
        if from_time:
            conditions.append(Incident.created_at >= as_utc(from_time))
        if to_time:
            conditions.append(Incident.created_at <= as_utc(to_time))
        if conditions:
            statement = statement.where(*conditions)
            count_stmt = count_stmt.where(*conditions)
        total = int(self.session.scalar(count_stmt) or 0)
        rows = self.session.scalars(
            statement.order_by(Incident.created_at.desc(), Incident.id.desc())
            .offset(offset)
            .limit(limit)
        ).all()
        items = [self.incident_to_dict(item) for item in rows]
        return {
            "items": items,
            "incidents": items,
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    def get_incident(self, incident_id: str) -> dict[str, Any]:
        return self.incident_to_dict(self._get_incident(incident_id))

    def get_timeline(self, incident_id: str) -> dict[str, Any]:
        self._get_incident(incident_id)
        events = self.session.scalars(
            select(IncidentEvent)
            .where(IncidentEvent.incident_id == incident_id)
            .order_by(IncidentEvent.created_at.asc(), IncidentEvent.id.asc())
        ).all()
        items = [self.event_to_dict(event) for event in events]
        return {
            "incident_id": incident_id,
            "events": items,
            "items": items,
            "total": len(items),
        }

    def get_approvals(self, incident_id: str) -> dict[str, Any]:
        self._get_incident(incident_id)
        approvals = self.session.scalars(
            select(IncidentApproval)
            .where(IncidentApproval.incident_id == incident_id)
            .order_by(IncidentApproval.created_at.asc(), IncidentApproval.id.asc())
        ).all()
        items = [self.approval_to_dict(approval) for approval in approvals]
        return {
            "incident_id": incident_id,
            "approvals": items,
            "items": items,
            "total": len(items),
        }

    def list_audit(
        self,
        *,
        incident_id: str | None = None,
        operator: str | None = None,
        event_type: str | None = None,
        stage: str | None = None,
        machine_id: str | None = None,
        machine_ids: frozenset[str] | set[str] | None = None,
        from_time: datetime | None = None,
        to_time: datetime | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        limit = max(1, min(int(limit), 500))
        offset = max(0, int(offset))
        conditions = []
        if incident_id:
            conditions.append(IncidentEvent.incident_id == incident_id)
        if operator:
            conditions.append(IncidentEvent.operator == operator)
        if event_type:
            conditions.append(IncidentEvent.event_type == event_type)
        if stage:
            conditions.append(IncidentEvent.stage == stage)
        if machine_id:
            conditions.append(
                IncidentEvent.incident_id.in_(
                    select(Incident.incident_id).where(Incident.machine_id == machine_id)
                )
            )
        if machine_ids is not None:
            conditions.append(
                IncidentEvent.incident_id.in_(
                    select(Incident.incident_id).where(
                        Incident.machine_id.in_(sorted(machine_ids))
                    )
                )
            )
        if from_time:
            conditions.append(IncidentEvent.created_at >= as_utc(from_time))
        if to_time:
            conditions.append(IncidentEvent.created_at <= as_utc(to_time))
        statement = select(IncidentEvent)
        count_stmt = select(func.count()).select_from(IncidentEvent)
        if conditions:
            statement = statement.where(*conditions)
            count_stmt = count_stmt.where(*conditions)
        total = int(self.session.scalar(count_stmt) or 0)
        rows = self.session.scalars(
            statement.order_by(IncidentEvent.created_at.desc(), IncidentEvent.id.desc())
            .offset(offset)
            .limit(limit)
        ).all()
        items = [self.event_to_dict(row) for row in rows]
        return {
            "items": items,
            "events": items,
            "total": total,
            "limit": limit,
            "offset": offset,
        }

