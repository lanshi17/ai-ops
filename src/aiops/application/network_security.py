"""Network attack monitoring, exposure analysis and controlled prevention block-list."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import secrets
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any

from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from aiops.application.platform_audit import record_platform_event
from aiops.contracts.schemas import (
    CollectedNetworkEvent,
    NetworkBlockRuleCreate,
    NetworkAttackDailyCreate,
    NetworkAttackReportCreate,
    NetworkSecurityEventCreate,
    NetworkSecurityEventStatusRequest,
)
from aiops.domain.errors import ApiError
from aiops.infrastructure.persistence.models import (
    Machine,
    MachineInventory,
    MachineInventorySnapshot,
    NetworkBlockRule,
    NetworkAttackDailyStat,
    NetworkSecurityEvent,
)
from aiops.infrastructure.security import (
    as_utc,
    canonical_json,
    isoformat_z,
    parse_datetime,
    redact_data,
    redact_text,
    utcnow,
)

SEVERITIES = ("critical", "high", "medium", "low", "info", "warning")
SEVERITY_RANK = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "warning": 3,
    "low": 2,
    "info": 1,
}
EVENT_STATUSES = ("open", "acknowledged", "mitigated", "closed", "false_positive")
ACTIVE_EVENT_STATUSES = ("open", "acknowledged", "mitigated")
BLOCK_STATUSES = ("proposed", "active", "expired", "revoked")
EVENT_STATUS_TRANSITIONS = {
    "open": {"acknowledged", "mitigated", "closed", "false_positive"},
    "acknowledged": {"mitigated", "closed", "false_positive"},
    "mitigated": {"closed"},
    "closed": set(),
    "false_positive": set(),
}
NETWORK_CATALOG_SECTIONS = (
    "listening_ports",
    "services",
    "certificates",
    "firewall_rules",
)
HIGH_RISK_PORTS = {
    21: ("medium", "ftp"),
    22: ("medium", "ssh"),
    23: ("critical", "telnet"),
    135: ("high", "msrpc"),
    139: ("high", "netbios"),
    161: ("medium", "snmp"),
    445: ("critical", "smb"),
    512: ("high", "rexec"),
    513: ("high", "rlogin"),
    514: ("high", "rsh"),
    1433: ("high", "mssql"),
    1521: ("high", "oracle"),
    2049: ("high", "nfs"),
    2375: ("critical", "docker"),
    2376: ("high", "docker-tls"),
    3306: ("high", "mysql"),
    3389: ("high", "rdp"),
    5432: ("high", "postgres"),
    5900: ("high", "vnc"),
    5985: ("high", "winrm"),
    5986: ("high", "winrm-tls"),
    6379: ("critical", "redis"),
    9200: ("high", "elasticsearch"),
    9300: ("high", "elasticsearch"),
    11211: ("high", "memcached"),
    27017: ("critical", "mongodb"),
}
PUBLIC_BIND_ADDRESSES = {
    "0.0.0.0",
    "::",
    "[::]",
    "*",
    "any",
    "all",
    "anywhere",
}
ANY_SOURCE_VALUES = {
    "0.0.0.0/0",
    "::/0",
    "0.0.0.0",
    "::",
    "[::]/0",
    "0.0.0.0/0.0.0.0",
    "any",
    "all",
    "*",
    "anywhere",
}
ALLOW_ACTIONS = {"allow", "accept", "permit", "pass"}
DEFAULT_EVENT_LIMIT = 50
DEFAULT_BLOCK_LIMIT = 50
DEFAULT_FINDING_LIMIT = 50
DEFAULT_EXPOSURE_LIMIT = 50
MAX_WEBHOOK_EVENTS = 100
MAX_WEBHOOK_BYTES = 262144
ENFORCEMENT_MODE = "requires_registered_action_job"
ENFORCEMENT_NOTE = (
    "Platform records only; apply via an approved registered Action and Job, "
    "never through automatic firewall changes."
)


def _severity_rank(value: str | None) -> int:
    return SEVERITY_RANK.get(str(value or "").lower(), 0)


def _downgrade_severity(value: str) -> str:
    return {
        "critical": "high",
        "high": "medium",
        "medium": "low",
        "low": "info",
        "info": "info",
        "warning": "low",
    }.get(value, value)


def _redacted_optional(value: str | None, *, max_length: int = 256) -> str | None:
    if value is None:
        return None
    return redact_text(value, max_length=max_length)


def _parse_datetime_value(value: Any) -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return as_utc(value)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if text.isdigit():
            try:
                return datetime.fromtimestamp(int(text), tz=timezone.utc)
            except (OverflowError, OSError, ValueError):
                return None
        try:
            return parse_datetime(text)
        except ValueError:
            return None
    return None


def normalize_network_security_webhook(payload: Any) -> list[NetworkSecurityEventCreate]:
    """Validate and normalize an untrusted network security webhook payload."""

    try:
        size = len(json.dumps(payload, ensure_ascii=False).encode("utf-8"))
    except (TypeError, ValueError) as exc:
        raise ApiError(
            "WEBHOOK_INVALID", "Network security webhook payload is not JSON-serializable"
        ) from exc
    if size > MAX_WEBHOOK_BYTES:
        raise ApiError(
            "WEBHOOK_INVALID",
            "Network security webhook payload exceeds size limit",
            details={"max_bytes": MAX_WEBHOOK_BYTES},
        )
    if not isinstance(payload, dict):
        raise ApiError(
            "WEBHOOK_INVALID", "Network security webhook payload must be a JSON object"
        )
    if payload.get("schema_version", 1) != 1:
        raise ApiError(
            "WEBHOOK_INVALID", "Network security webhook schema_version must be 1"
        )
    unknown = set(payload) - {"schema_version", "sensor", "events", "source"}
    if unknown:
        raise ApiError(
            "WEBHOOK_INVALID",
            "Network security webhook contains unknown fields",
            details={"unknown": sorted(unknown)},
        )
    sensor = payload.get("sensor")
    if not isinstance(sensor, str) or not sensor.strip():
        raise ApiError("WEBHOOK_INVALID", "Network security webhook requires sensor")
    events = payload.get("events")
    if not isinstance(events, list) or not events:
        raise ApiError(
            "WEBHOOK_INVALID",
            "Network security webhook requires a non-empty events array",
        )
    if len(events) > MAX_WEBHOOK_EVENTS:
        raise ApiError(
            "WEBHOOK_INVALID",
            "Too many events in one network security webhook payload",
            details={"max_events": MAX_WEBHOOK_EVENTS},
        )
    normalized: list[NetworkSecurityEventCreate] = []
    for index, item in enumerate(events):
        if not isinstance(item, dict):
            raise ApiError(
                "WEBHOOK_INVALID",
                "Each network security webhook event must be an object",
                details={"index": index},
            )
        merged = dict(item)
        merged.setdefault("sensor", sensor.strip())
        merged.setdefault("create_incident", True)
        try:
            normalized.append(NetworkSecurityEventCreate.model_validate(merged))
        except ValidationError as exc:
            errors = [
                {
                    "path": ".".join(str(part) for part in error.get("loc", ())),
                    "reason": str(error.get("msg", "invalid")),
                }
                for error in exc.errors()[:10]
            ]
            raise ApiError(
                "WEBHOOK_INVALID",
                "Network security webhook event failed validation",
                details={"index": index, "errors": errors},
            ) from exc
    return normalized


def _event_fingerprint(
    data: NetworkSecurityEventCreate, occurred_at: datetime
) -> str:
    if data.external_id:
        material: Any = {
            "sensor": data.sensor,
            "external_id": data.external_id,
        }
    else:
        material = {
            "sensor": data.sensor,
            "event_type": data.event_type,
            "src_ip": data.src_ip,
            "dst_ip": data.dst_ip,
            "dst_port": data.dst_port,
            "protocol": data.protocol,
            "occurred_at": isoformat_z(as_utc(occurred_at)),
        }
    return hashlib.sha256(canonical_json(material).encode("utf-8")).hexdigest()


def _extract_network_catalog(report: dict[str, Any] | None) -> dict[str, list[Any]]:
    source = report if isinstance(report, dict) else {}

    def list_field(*names: str) -> list[Any]:
        for name in names:
            value = source.get(name)
            if isinstance(value, list):
                return [
                    redact_data(item, max_string=512, max_items=64)
                    for item in value[:256]
                ]
        return []

    return {
        "listening_ports": list_field("listening_ports", "ports"),
        "services": list_field("services", "service_catalog"),
        "certificates": list_field("certificates", "tls_certificates"),
        "firewall_rules": list_field(
            "firewall_rules", "network_firewall_rules"
        ),
    }


def _as_dict(item: Any) -> dict[str, Any]:
    return item if isinstance(item, dict) else {}


def _first_present(data: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in data and data[key] is not None and data[key] != "":
            return data[key]
    return None


def _parse_port_entry(item: Any) -> dict[str, Any] | None:
    data = _as_dict(item)
    port_value = _first_present(
        data,
        "port",
        "local_port",
        "listen_port",
        "listen",
        "number",
        "port_number",
    )
    protocol = _first_present(data, "protocol", "proto")
    address = _first_present(
        data,
        "address",
        "bind",
        "bind_address",
        "local_address",
        "host",
        "ip",
        "listen_address",
    )
    process = _first_present(
        data,
        "process",
        "process_name",
        "service",
        "name",
        "program",
        "command",
    )
    if isinstance(item, str):
        text = item.strip()
        if not text:
            return None
        if ":" in text and not text.startswith("::"):
            host, _, port_part = text.rpartition(":")
            address = address or host.strip("[]")
            text = port_part
        if "/" in text:
            port_part, _, proto_part = text.partition("/")
            text = port_part
            protocol = protocol or proto_part
        port_value = text
    if isinstance(port_value, str):
        port_text = port_value.strip()
        if "/" in port_text:
            port_text, _, proto_part = port_text.partition("/")
            protocol = protocol or proto_part
        if not port_text.isdigit():
            return None
        port_value = int(port_text)
    if isinstance(port_value, bool) or not isinstance(port_value, int):
        return None
    if not 1 <= port_value <= 65535:
        return None
    address_text = str(address).strip() if address is not None else None
    return {
        "port": port_value,
        "protocol": str(protocol).strip().lower() if protocol else "tcp",
        "address": address_text,
        "process": str(process).strip() if process else None,
    }


def _is_loopback_address(address: str | None) -> bool:
    if not address:
        return False
    text = address.strip().strip("[]").lower()
    if text == "localhost":
        return True
    try:
        return ipaddress.ip_address(text).is_loopback
    except ValueError:
        return text.startswith("127.") or text == "::1"


def _is_public_bind(address: str | None) -> bool:
    if not address:
        return True
    return address.strip().lower() in PUBLIC_BIND_ADDRESSES


def _parse_port_range(value: Any) -> tuple[int, int] | None:
    if value is None:
        return None
    text = str(value).strip().lower()
    if text in {"", "any", "all", "*", "anywhere", "none"}:
        return (0, 65535) if text in {"any", "all", "*"} else None
    for separator in ("-", ":", "_"):
        if separator in text:
            left, _, right = text.partition(separator)
            if left.isdigit() and right.isdigit():
                low, high = int(left), int(right)
                if low <= high and 1 <= low <= 65535 and 1 <= high <= 65535:
                    return (low, high)
            return None
    if text.isdigit():
        number = int(text)
        if 1 <= number <= 65535:
            return (number, number)
    return None


def _finding_identity(
    machine_id: str, kind: str, key: str
) -> str:
    digest = hashlib.sha256(
        canonical_json({"machine_id": machine_id, "kind": kind, "key": key}).encode(
            "utf-8"
        )
    ).hexdigest()
    return f"NSF-{digest[:24].upper()}"


def _make_finding(
    *,
    machine_id: str,
    severity: str,
    kind: str,
    key: str,
    title: str,
    summary: str,
    recommendation: str,
    evidence: dict[str, Any],
    received_at: datetime | None,
) -> dict[str, Any]:
    return {
        "finding_id": _finding_identity(machine_id, kind, key),
        "machine_id": machine_id,
        "severity": severity,
        "kind": kind,
        "key": key,
        "title": title,
        "summary": summary,
        "recommendation": recommendation,
        "evidence": redact_data(evidence, max_string=512, max_items=64),
        "source_received_at": isoformat_z(received_at),
    }


def collect_machine_findings(
    machine_id: str,
    report: dict[str, Any] | None,
    *,
    received_at: datetime | None,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Compute nondestructive prevention findings from the latest inventory report."""

    current = as_utc(now or utcnow())
    catalog = _extract_network_catalog(report)
    findings: dict[str, dict[str, Any]] = {}

    def add(finding: dict[str, Any]) -> None:
        existing = findings.get(finding["finding_id"])
        if existing is None or _severity_rank(finding["severity"]) > _severity_rank(
            existing["severity"]
        ):
            findings[finding["finding_id"]] = finding

    for item in catalog["listening_ports"]:
        parsed = _parse_port_entry(item)
        if parsed is None:
            continue
        port = parsed["port"]
        risk = HIGH_RISK_PORTS.get(port)
        if risk is None:
            continue
        address = parsed["address"]
        if _is_loopback_address(address):
            continue
        base_severity, service_name = risk
        public = _is_public_bind(address)
        severity = base_severity if public else _downgrade_severity(base_severity)
        key = f"{port}/{parsed['protocol']}/{parsed['process'] or 'unknown'}"
        add(
            _make_finding(
                machine_id=machine_id,
                severity=severity,
                kind="exposed_high_risk_port",
                key=key,
                title=f"High-risk service {service_name} exposed on port {port}",
                summary=(
                    f"Machine {machine_id} listens on port {port} "
                    f"({service_name}, {parsed['protocol']}) at "
                    f"{address or 'unknown/any address'}."
                ),
                recommendation=(
                    "Restrict the listener to loopback or a trusted management network, "
                    "or block the port at the firewall after owner approval."
                ),
                evidence={
                    "port": port,
                    "protocol": parsed["protocol"],
                    "address": address,
                    "process": parsed["process"],
                    "public_bind": public,
                    "risk_service": service_name,
                },
                received_at=received_at,
            )
        )

    for item in catalog["certificates"]:
        data = _as_dict(item)
        expires_raw = _first_present(
            data,
            "expires_at",
            "not_after",
            "notAfter",
            "expiry",
            "expires",
            "exp",
            "valid_until",
        )
        expires_at = _parse_datetime_value(expires_raw)
        if expires_at is None:
            continue
        name = str(
            _first_present(
                data,
                "name",
                "subject",
                "common_name",
                "host",
                "domain",
                "path",
                "file",
            )
            or "unnamed-certificate"
        )[:256]
        days_left = round((as_utc(expires_at) - current).total_seconds() / 86400, 1)
        if days_left <= 0:
            severity = "critical"
            kind = "certificate_expired"
            title = f"Certificate expired: {name}"
            recommendation = "Renew and redeploy the certificate immediately."
        elif days_left <= 30:
            severity = "high"
            kind = "certificate_expiring"
            title = f"Certificate expires within 30 days: {name}"
            recommendation = "Renew and deploy the certificate before expiry."
        else:
            continue
        add(
            _make_finding(
                machine_id=machine_id,
                severity=severity,
                kind=kind,
                key=name,
                title=title,
                summary=(
                    f"Certificate {name} on {machine_id} expires at "
                    f"{isoformat_z(expires_at)} ({days_left} days)."
                ),
                recommendation=recommendation,
                evidence={
                    "name": name,
                    "expires_at": isoformat_z(expires_at),
                    "days_left": days_left,
                },
                received_at=received_at,
            )
        )

    for index, item in enumerate(catalog["firewall_rules"]):
        data = _as_dict(item)
        action = str(
            _first_present(data, "action", "decision", "verdict", "policy")
            or ""
        ).strip().lower()
        if action not in ALLOW_ACTIONS:
            continue
        direction = str(
            _first_present(data, "direction", "chain", "flow") or ""
        ).strip().lower()
        if direction in {"egress", "outbound", "output"}:
            continue
        source = str(
            _first_present(
                data,
                "source",
                "source_address",
                "src",
                "cidr",
                "from",
                "source_cidr",
                "remote",
            )
            or ""
        ).strip().lower()
        if source not in ANY_SOURCE_VALUES:
            continue
        port_value = _first_present(
            data,
            "port",
            "dst_port",
            "dport",
            "destination_port",
            "port_range",
            "ports",
            "to_port",
        )
        rule_name = str(
            _first_present(data, "name", "rule", "id", "description")
            or f"rule-{index}"
        )[:256]
        port_text = str(port_value).strip().lower() if port_value is not None else ""
        port_range = _parse_port_range(port_value)
        if port_text in {"", "any", "all", "*"} or (
            port_range is not None and port_range == (0, 65535)
        ):
            add(
                _make_finding(
                    machine_id=machine_id,
                    severity="critical",
                    kind="firewall_allow_all",
                    key=rule_name,
                    title=f"Firewall allows any source to all ports: {rule_name}",
                    summary=(
                        f"Firewall rule {rule_name} on {machine_id} permits traffic "
                        "from any source to all ports."
                    ),
                    recommendation=(
                        "Restrict the rule to required source networks and ports, "
                        "then reload the firewall after owner approval."
                    ),
                    evidence={
                        "rule": rule_name,
                        "action": action,
                        "source": source,
                        "port": port_text or "any",
                        "protocol": _first_present(data, "protocol", "proto"),
                    },
                    received_at=received_at,
                )
            )
            continue
        if port_range is None:
            continue
        matched: list[int] = []
        severity = "medium"
        for port, (port_severity, _service) in HIGH_RISK_PORTS.items():
            if port_range[0] <= port <= port_range[1]:
                matched.append(port)
                if _severity_rank(port_severity) > _severity_rank(severity):
                    severity = port_severity
        if not matched:
            continue
        add(
            _make_finding(
                machine_id=machine_id,
                severity=severity,
                kind="firewall_allows_high_risk_port",
                key=rule_name,
                title=f"Firewall allows any source to high-risk port: {rule_name}",
                summary=(
                    f"Firewall rule {rule_name} on {machine_id} permits any source "
                    f"to port range {port_range[0]}-{port_range[1]} "
                    f"(matches {sorted(matched)})."
                ),
                recommendation=(
                    "Limit the source range for the high-risk service or disable "
                    "public access after owner approval."
                ),
                evidence={
                    "rule": rule_name,
                    "action": action,
                    "source": source,
                    "port": port_text,
                    "matched_high_risk_ports": sorted(matched),
                    "protocol": _first_present(data, "protocol", "proto"),
                },
                received_at=received_at,
            )
        )

    return sorted(
        findings.values(),
        key=lambda item: (
            -_severity_rank(item["severity"]),
            item["kind"],
            item["key"],
        ),
    )


class NetworkSecurityService:
    def __init__(self, session: Session) -> None:
        self.session = session

    # ------------------------------------------------------------------ helpers

    def _get_machine(self, machine_id: str) -> Machine:
        machine = self.session.scalar(
            select(Machine).where(Machine.machine_id == machine_id)
        )
        if machine is None:
            raise ApiError("MACHINE_NOT_FOUND", f"Machine not found: {machine_id}")
        return machine

    def _require_event_machine(self, machine_id: str | None) -> None:
        if machine_id:
            self._get_machine(machine_id)

    def _get_event(self, event_id: str) -> NetworkSecurityEvent:
        event = self.session.scalar(
            select(NetworkSecurityEvent).where(
                NetworkSecurityEvent.event_id == event_id
            )
        )
        if event is None:
            raise ApiError(
                "NOT_FOUND", f"Network security event not found: {event_id}"
            )
        return event

    def _get_block_rule(self, rule_id: str) -> NetworkBlockRule:
        rule = self.session.scalar(
            select(NetworkBlockRule).where(NetworkBlockRule.rule_id == rule_id)
        )
        if rule is None:
            raise ApiError("NOT_FOUND", f"Network block rule not found: {rule_id}")
        return rule

    @staticmethod
    def event_to_dict(event: NetworkSecurityEvent) -> dict[str, Any]:
        return {
            "event_id": event.event_id,
            "external_id": event.external_id,
            "fingerprint": event.fingerprint,
            "source": event.source,
            "sensor": event.sensor,
            "event_type": event.event_type,
            "severity": event.severity,
            "status": event.status,
            "action": event.action,
            "src_ip": event.src_ip,
            "dst_ip": event.dst_ip,
            "dst_port": event.dst_port,
            "protocol": event.protocol,
            "rule_id": event.rule_id,
            "machine_id": event.machine_id,
            "target": event.target,
            "details": event.details or {},
            "occurred_at": isoformat_z(event.occurred_at),
            "first_seen_at": isoformat_z(event.first_seen_at),
            "last_seen_at": isoformat_z(event.last_seen_at),
            "occurrences": int(event.occurrences or 1),
            "incident_id": event.incident_id,
            "status_note": event.status_note,
            "created_by": event.created_by,
            "acknowledged_by": event.acknowledged_by,
            "acknowledged_at": isoformat_z(event.acknowledged_at),
            "closed_at": isoformat_z(event.closed_at),
            "created_at": isoformat_z(event.created_at),
            "updated_at": isoformat_z(event.updated_at),
        }

    @staticmethod
    def _block_effective_status(
        rule: NetworkBlockRule, now: datetime
    ) -> str:
        if rule.status in {"proposed", "active"} and rule.expires_at is not None:
            if as_utc(rule.expires_at) <= as_utc(now):
                return "expired"
        return rule.status

    @classmethod
    def block_rule_to_dict(
        cls, rule: NetworkBlockRule, *, now: datetime | None = None
    ) -> dict[str, Any]:
        current = as_utc(now or utcnow())
        effective = cls._block_effective_status(rule, current)
        return {
            "rule_id": rule.rule_id,
            "indicator": rule.indicator,
            "indicator_type": rule.indicator_type,
            "reason": rule.reason,
            "source_event_id": rule.source_event_id,
            "status": rule.status,
            "effective_status": effective,
            "expired": effective == "expired",
            "created_by": rule.created_by,
            "approved_by": rule.approved_by,
            "created_at": isoformat_z(rule.created_at),
            "approved_at": isoformat_z(rule.approved_at),
            "expires_at": isoformat_z(rule.expires_at),
            "revoked_by": rule.revoked_by,
            "revoked_at": isoformat_z(rule.revoked_at),
            "updated_at": isoformat_z(rule.updated_at),
            "enforcement": ENFORCEMENT_MODE,
            "enforcement_note": ENFORCEMENT_NOTE,
        }

    @staticmethod
    def _canonical_indicator(indicator: str) -> tuple[str, str]:
        text = str(indicator).strip()
        try:
            if "/" in text:
                network = ipaddress.ip_network(text, strict=False)
                min_prefix = 8 if network.version == 4 else 16
                if network.prefixlen < min_prefix:
                    raise ApiError(
                        "VALIDATION_ERROR",
                        f"CIDR prefix is too broad; minimum /{min_prefix} is allowed",
                    )
                canonical = str(network)
                indicator_type = "cidr"
            else:
                canonical = str(ipaddress.ip_address(text))
                indicator_type = "ip"
        except ApiError:
            raise
        except ValueError as exc:
            raise ApiError(
                "VALIDATION_ERROR",
                "indicator must be a valid IPv4/IPv6 address or CIDR",
            ) from exc
        if len(canonical) > 64:
            raise ApiError("VALIDATION_ERROR", "indicator is too long")
        return canonical, indicator_type

    # ------------------------------------------------------------------ events

    def ingest_event(
        self,
        data: NetworkSecurityEventCreate,
        *,
        source: str,
        actor: str,
        actor_role: str,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        now = utcnow()
        occurred_at = as_utc(data.occurred_at or now)
        self._require_event_machine(data.machine_id)
        fingerprint = _event_fingerprint(data, occurred_at)
        existing = self.session.scalar(
            select(NetworkSecurityEvent).where(
                NetworkSecurityEvent.fingerprint == fingerprint
            )
        )
        if existing is not None:
            existing.occurrences = int(existing.occurrences or 1) + 1
            previous_last = as_utc(existing.last_seen_at)
            existing.last_seen_at = max(previous_last, occurred_at)
            if existing.machine_id is None and data.machine_id:
                existing.machine_id = data.machine_id
            if _severity_rank(data.severity) > _severity_rank(existing.severity):
                existing.severity = data.severity
            existing.updated_at = now
            self.session.commit()
            return {
                "event": self.event_to_dict(existing),
                "event_id": existing.event_id,
                "created": False,
                "duplicate": True,
                "deduplicated": True,
            }
        event = NetworkSecurityEvent(
            event_id=f"NSE-{now.year}-{secrets.token_hex(5).upper()}",
            external_id=data.external_id,
            fingerprint=fingerprint,
            source=source[:32],
            sensor=data.sensor,
            event_type=redact_text(data.event_type, max_length=128),
            severity=data.severity,
            status="open",
            action=data.action,
            src_ip=data.src_ip,
            dst_ip=data.dst_ip,
            dst_port=data.dst_port,
            protocol=data.protocol,
            rule_id=_redacted_optional(data.rule_id, max_length=128),
            machine_id=data.machine_id,
            target=_redacted_optional(data.target, max_length=256),
            details=redact_data(data.details, max_string=512, max_items=100),
            occurred_at=occurred_at,
            first_seen_at=occurred_at,
            last_seen_at=now,
            occurrences=1,
            created_by=actor[:128],
            created_at=now,
            updated_at=now,
        )
        self.session.add(event)
        self.session.flush()
        record_platform_event(
            self.session,
            actor=actor,
            actor_role=actor_role,
            action="network_security_event_ingested",
            resource_type="network_security_event",
            resource_id=event.event_id,
            details={
                "source": event.source,
                "sensor": event.sensor,
                "event_type": event.event_type,
                "severity": event.severity,
                "action": event.action,
                "machine_id": event.machine_id,
                "src_ip": event.src_ip,
                "dst_ip": event.dst_ip,
                "dst_port": event.dst_port,
            },
            request_id=request_id,
        )
        self.session.commit()
        return {
            "event": self.event_to_dict(event),
            "event_id": event.event_id,
            "created": True,
            "duplicate": False,
            "deduplicated": False,
        }

    def attach_incident(
        self,
        event_id: str,
        incident_id: str,
        *,
        actor: str,
        actor_role: str,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        event = self._get_event(event_id)
        if event.incident_id == incident_id:
            return {**self.event_to_dict(event), "idempotent": True}
        if event.incident_id and event.incident_id != incident_id:
            raise ApiError(
                "CONFLICT",
                "Network security event is already linked to another incident",
                details={"incident_id": event.incident_id},
            )
        event.incident_id = incident_id
        event.updated_at = utcnow()
        record_platform_event(
            self.session,
            actor=actor,
            actor_role=actor_role,
            action="network_security_event_linked_incident",
            resource_type="network_security_event",
            resource_id=event.event_id,
            details={"incident_id": incident_id},
            request_id=request_id,
        )
        self.session.commit()
        return {**self.event_to_dict(event), "idempotent": False}

    def list_events(
        self,
        *,
        severity: str | None = None,
        status: str | None = None,
        sensor: str | None = None,
        source: str | None = None,
        machine_id: str | None = None,
        machine_ids: frozenset[str] | None = None,
        from_time: datetime | None = None,
        to_time: datetime | None = None,
        limit: int = DEFAULT_EVENT_LIMIT,
        offset: int = 0,
    ) -> dict[str, Any]:
        conditions = []
        if severity:
            conditions.append(
                NetworkSecurityEvent.severity == severity.strip().lower()
            )
        if status:
            conditions.append(NetworkSecurityEvent.status == status.strip().lower())
        if sensor:
            conditions.append(NetworkSecurityEvent.sensor == sensor.strip().lower())
        if source:
            conditions.append(NetworkSecurityEvent.source == source.strip().lower())
        if machine_id:
            conditions.append(NetworkSecurityEvent.machine_id == machine_id)
        if machine_ids is not None:
            conditions.append(
                NetworkSecurityEvent.machine_id.in_(tuple(sorted(machine_ids)))
            )
        if from_time is not None:
            conditions.append(NetworkSecurityEvent.occurred_at >= as_utc(from_time))
        if to_time is not None:
            conditions.append(NetworkSecurityEvent.occurred_at <= as_utc(to_time))
        query = select(NetworkSecurityEvent)
        count_query = select(func.count()).select_from(NetworkSecurityEvent)
        if conditions:
            query = query.where(*conditions)
            count_query = count_query.where(*conditions)
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        total = int(self.session.scalar(count_query) or 0)
        rows = self.session.scalars(
            query.order_by(
                NetworkSecurityEvent.occurred_at.desc(),
                NetworkSecurityEvent.id.desc(),
            )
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

    def get_event(self, event_id: str) -> dict[str, Any]:
        return self.event_to_dict(self._get_event(event_id))

    def update_event_status(
        self,
        event_id: str,
        payload: NetworkSecurityEventStatusRequest,
        *,
        actor: str,
        actor_role: str,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        event = self._get_event(event_id)
        previous = event.status
        target = payload.status
        if target == previous:
            return {
                **self.event_to_dict(event),
                "previous_status": previous,
                "idempotent": True,
            }
        allowed = EVENT_STATUS_TRANSITIONS.get(previous, set())
        if target not in allowed:
            raise ApiError(
                "INVALID_STATE_TRANSITION",
                f"Network security event cannot transition from {previous} to {target}",
            )
        now = utcnow()
        event.status = target
        if payload.note is not None:
            event.status_note = redact_text(payload.note, max_length=1000)
        event.updated_at = now
        if target == "acknowledged":
            event.acknowledged_by = actor[:128]
            event.acknowledged_at = now
        if target in {"closed", "false_positive"}:
            event.closed_at = now
        record_platform_event(
            self.session,
            actor=actor,
            actor_role=actor_role,
            action="network_security_event_status_changed",
            resource_type="network_security_event",
            resource_id=event.event_id,
            details={
                "from": previous,
                "to": target,
                "note": event.status_note,
            },
            request_id=request_id,
        )
        self.session.commit()
        return {
            **self.event_to_dict(event),
            "previous_status": previous,
            "idempotent": False,
        }

    # ------------------------------------------------------------------ block list

    def create_block_rule(
        self,
        payload: NetworkBlockRuleCreate,
        *,
        actor: str,
        actor_role: str,
        request_id: str | None = None,
        machine_ids: frozenset[str] | None = None,
    ) -> dict[str, Any]:
        now = utcnow()
        indicator, indicator_type = self._canonical_indicator(payload.indicator)
        if payload.expires_at is not None and as_utc(payload.expires_at) <= now:
            raise ApiError(
                "VALIDATION_ERROR", "expires_at must be in the future"
            )
        source_event = None
        if payload.source_event_id:
            source_event = self._get_event(payload.source_event_id)
            if (
                machine_ids is not None
                and source_event.machine_id not in machine_ids
            ):
                raise ApiError(
                    "FORBIDDEN",
                    "Source event is outside the user's machine scope",
                    details={"event_id": source_event.event_id},
                )
        existing_rules = self.session.scalars(
            select(NetworkBlockRule).where(
                NetworkBlockRule.indicator == indicator,
                NetworkBlockRule.status.in_(("proposed", "active")),
            )
        ).all()
        for existing in existing_rules:
            if self._block_effective_status(existing, now) != "expired":
                raise ApiError(
                    "CONFLICT",
                    f"An active or proposed block rule already exists for {indicator}",
                    details={"rule_id": existing.rule_id},
                )
        rule = NetworkBlockRule(
            rule_id=f"NBR-{now.year}-{secrets.token_hex(5).upper()}",
            indicator=indicator,
            indicator_type=indicator_type,
            reason=redact_text(payload.reason, max_length=500),
            source_event_id=payload.source_event_id,
            status="proposed",
            created_by=actor[:128],
            created_at=now,
            expires_at=as_utc(payload.expires_at) if payload.expires_at else None,
            updated_at=now,
        )
        self.session.add(rule)
        self.session.flush()
        record_platform_event(
            self.session,
            actor=actor,
            actor_role=actor_role,
            action="network_block_rule_created",
            resource_type="network_block_rule",
            resource_id=rule.rule_id,
            details={
                "indicator": rule.indicator,
                "indicator_type": rule.indicator_type,
                "reason": rule.reason,
                "source_event_id": rule.source_event_id,
                "expires_at": isoformat_z(rule.expires_at),
                "status": rule.status,
            },
            request_id=request_id,
        )
        self.session.commit()
        return {
            **self.block_rule_to_dict(rule, now=now),
            "idempotent": False,
        }

    def list_block_rules(
        self,
        *,
        status: str | None = None,
        indicator: str | None = None,
        limit: int = DEFAULT_BLOCK_LIMIT,
        offset: int = 0,
    ) -> dict[str, Any]:
        now = utcnow()
        rows = self.session.scalars(
            select(NetworkBlockRule).order_by(
                NetworkBlockRule.created_at.desc(), NetworkBlockRule.id.desc()
            )
        ).all()
        canonical_indicator = None
        if indicator:
            canonical_indicator, _ = self._canonical_indicator(indicator)
        target_status = status.strip().lower() if status else None
        if target_status and target_status not in BLOCK_STATUSES:
            raise ApiError(
                "VALIDATION_ERROR", f"Unknown block rule status: {target_status}"
            )
        filtered: list[dict[str, Any]] = []
        for row in rows:
            item = self.block_rule_to_dict(row, now=now)
            if canonical_indicator and row.indicator != canonical_indicator:
                continue
            if target_status and item["effective_status"] != target_status:
                continue
            filtered.append(item)
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        return {
            "items": filtered[offset : offset + limit],
            "rules": filtered[offset : offset + limit],
            "total": len(filtered),
            "limit": limit,
            "offset": offset,
        }

    def get_block_rule(self, rule_id: str) -> dict[str, Any]:
        return self.block_rule_to_dict(self._get_block_rule(rule_id))

    def approve_block_rule(
        self,
        rule_id: str,
        *,
        actor: str,
        actor_role: str,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        rule = self._get_block_rule(rule_id)
        now = utcnow()
        effective = self._block_effective_status(rule, now)
        if effective == "active":
            return {
                **self.block_rule_to_dict(rule, now=now),
                "idempotent": True,
            }
        if effective == "expired":
            raise ApiError(
                "INVALID_STATE_TRANSITION",
                "Expired block rule cannot be approved",
            )
        if rule.status != "proposed":
            raise ApiError(
                "INVALID_STATE_TRANSITION",
                f"Block rule cannot be approved from {rule.status}",
            )
        rule.status = "active"
        rule.approved_by = actor[:128]
        rule.approved_at = now
        rule.updated_at = now
        record_platform_event(
            self.session,
            actor=actor,
            actor_role=actor_role,
            action="network_block_rule_approved",
            resource_type="network_block_rule",
            resource_id=rule.rule_id,
            details={
                "indicator": rule.indicator,
                "approved_by": rule.approved_by,
                "expires_at": isoformat_z(rule.expires_at),
                "enforcement": ENFORCEMENT_MODE,
            },
            request_id=request_id,
        )
        self.session.commit()
        return {
            **self.block_rule_to_dict(rule, now=now),
            "idempotent": False,
        }

    def revoke_block_rule(
        self,
        rule_id: str,
        *,
        actor: str,
        actor_role: str,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        rule = self._get_block_rule(rule_id)
        now = utcnow()
        if rule.status == "revoked":
            return {
                **self.block_rule_to_dict(rule, now=now),
                "idempotent": True,
            }
        if rule.status not in {"proposed", "active"}:
            raise ApiError(
                "INVALID_STATE_TRANSITION",
                f"Block rule cannot be revoked from {rule.status}",
            )
        rule.status = "revoked"
        rule.revoked_by = actor[:128]
        rule.revoked_at = now
        rule.updated_at = now
        record_platform_event(
            self.session,
            actor=actor,
            actor_role=actor_role,
            action="network_block_rule_revoked",
            resource_type="network_block_rule",
            resource_id=rule.rule_id,
            details={
                "indicator": rule.indicator,
                "revoked_by": rule.revoked_by,
            },
            request_id=request_id,
        )
        self.session.commit()
        return {
            **self.block_rule_to_dict(rule, now=now),
            "idempotent": False,
        }

    # ------------------------------------------------------------------ exposure/findings/drift

    def _machines(self, machine_ids: frozenset[str] | None) -> list[Machine]:
        machines = self.session.scalars(
            select(Machine).order_by(Machine.machine_id.asc())
        ).all()
        if machine_ids is not None:
            machines = [
                machine
                for machine in machines
                if machine.machine_id in machine_ids
            ]
        return machines

    def _inventory_map(
        self, machine_ids: list[str]
    ) -> dict[str, MachineInventory]:
        if not machine_ids:
            return {}
        rows = self.session.scalars(
            select(MachineInventory).where(
                MachineInventory.machine_id.in_(tuple(machine_ids))
            )
        ).all()
        return {row.machine_id: row for row in rows}

    def list_exposure(
        self,
        *,
        machine_ids: frozenset[str] | None = None,
        limit: int = DEFAULT_EXPOSURE_LIMIT,
        offset: int = 0,
    ) -> dict[str, Any]:
        machines = self._machines(machine_ids)
        total = len(machines)
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        page = machines[offset : offset + limit]
        inventories = self._inventory_map([m.machine_id for m in page])
        items: list[dict[str, Any]] = []
        for machine in page:
            inventory = inventories.get(machine.machine_id)
            report = (
                inventory.report
                if inventory is not None and isinstance(inventory.report, dict)
                else {}
            )
            catalog = _extract_network_catalog(report)
            counts = {section: len(values) for section, values in catalog.items()}
            findings = (
                collect_machine_findings(
                    machine.machine_id,
                    report,
                    received_at=inventory.received_at if inventory else None,
                )
                if inventory is not None
                else []
            )
            items.append(
                {
                    "machine_id": machine.machine_id,
                    "name": machine.name,
                    "address": machine.address,
                    "environment": machine.environment,
                    "enabled": bool(machine.enabled),
                    "available": inventory is not None,
                    "inventory_received_at": (
                        isoformat_z(inventory.received_at) if inventory else None
                    ),
                    "counts": counts,
                    "finding_counts": {
                        "total": len(findings),
                        "high_risk": sum(
                            1
                            for item in findings
                            if item["severity"] in {"critical", "high"}
                        ),
                    },
                }
            )
        return {
            "items": items,
            "machines": items,
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    def get_exposure(self, machine_id: str) -> dict[str, Any]:
        machine = self._get_machine(machine_id)
        inventory = self.session.scalar(
            select(MachineInventory).where(
                MachineInventory.machine_id == machine.machine_id
            )
        )
        if inventory is None:
            return {
                "machine_id": machine.machine_id,
                "name": machine.name,
                "address": machine.address,
                "available": False,
                "inventory_received_at": None,
                "sections": {
                    section: [] for section in NETWORK_CATALOG_SECTIONS
                },
                "counts": {
                    section: 0 for section in NETWORK_CATALOG_SECTIONS
                },
                "findings": [],
            }
        report = inventory.report if isinstance(inventory.report, dict) else {}
        catalog = _extract_network_catalog(report)
        findings = collect_machine_findings(
            machine.machine_id,
            report,
            received_at=inventory.received_at,
        )
        return {
            "machine_id": machine.machine_id,
            "name": machine.name,
            "address": machine.address,
            "environment": machine.environment,
            "available": True,
            "inventory_received_at": isoformat_z(inventory.received_at),
            "sections": catalog,
            "counts": {section: len(values) for section, values in catalog.items()},
            "findings": findings,
        }

    def list_findings(
        self,
        *,
        machine_ids: frozenset[str] | None = None,
        machine_id: str | None = None,
        severity: str | None = None,
        kind: str | None = None,
        limit: int = DEFAULT_FINDING_LIMIT,
        offset: int = 0,
    ) -> dict[str, Any]:
        if machine_id:
            machine = self._get_machine(machine_id)
            if machine_ids is not None and machine.machine_id not in machine_ids:
                raise ApiError(
                    "FORBIDDEN",
                    "Machine is outside the user's machine scope",
                    details={"machine_id": machine_id},
                )
            machines = [machine]
        else:
            machines = self._machines(machine_ids)
        inventories = self._inventory_map([m.machine_id for m in machines])
        now = utcnow()
        severity_filter = severity.strip().lower() if severity else None
        kind_filter = kind.strip().lower() if kind else None
        findings: list[dict[str, Any]] = []
        for machine in machines:
            inventory = inventories.get(machine.machine_id)
            if inventory is None:
                continue
            report = inventory.report if isinstance(inventory.report, dict) else {}
            for finding in collect_machine_findings(
                machine.machine_id,
                report,
                received_at=inventory.received_at,
                now=now,
            ):
                if severity_filter and finding["severity"] != severity_filter:
                    continue
                if kind_filter and finding["kind"] != kind_filter:
                    continue
                findings.append(finding)
        findings.sort(
            key=lambda item: (
                -_severity_rank(item["severity"]),
                item["machine_id"],
                item["kind"],
                item["key"],
            )
        )
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        page = findings[offset : offset + limit]
        return {
            "items": page,
            "findings": page,
            "total": len(findings),
            "limit": limit,
            "offset": offset,
        }

    @staticmethod
    def _canonical_section_item(section: str, item: Any) -> str:
        if not isinstance(item, dict):
            return json.dumps(item, ensure_ascii=False, sort_keys=True)

        def value(*keys: str) -> str | None:
            for key in keys:
                if item.get(key) not in (None, ""):
                    return str(item.get(key))
            return None

        if section == "listening_ports":
            port = value("port", "local_port", "listen_port")
            protocol = value("protocol", "proto") or ""
            address = value("address", "bind", "host", "ip") or ""
            if port is not None:
                return f"{address}:{port}/{protocol}"
        elif section == "services":
            name = value("name", "service")
            if name is not None:
                return name
        elif section == "certificates":
            name = value("name", "subject", "common_name", "host", "domain", "path")
            if name is not None:
                return name
        elif section == "firewall_rules":
            name = value("name", "rule", "id")
            if name is not None:
                return name
            action = value("action", "decision", "verdict") or ""
            source = value("source", "source_address", "src", "cidr") or ""
            port = value("port", "dst_port", "dport", "port_range") or ""
            return f"{action}:{source}:{port}"
        identity = value("name", "service", "id", "subject", "port")
        if identity is not None:
            return identity
        return json.dumps(item, ensure_ascii=False, sort_keys=True)

    def get_drift(
        self,
        machine_id: str,
        *,
        from_snapshot_id: int | None = None,
        to_snapshot_id: int | None = None,
    ) -> dict[str, Any]:
        machine = self._get_machine(machine_id)
        rows = self.session.scalars(
            select(MachineInventorySnapshot)
            .where(MachineInventorySnapshot.machine_id == machine.machine_id)
            .order_by(
                MachineInventorySnapshot.received_at.desc(),
                MachineInventorySnapshot.id.desc(),
            )
        ).all()
        if not rows:
            raise ApiError(
                "NOT_FOUND",
                f"No inventory snapshots available for machine: {machine.machine_id}",
            )
        by_id = {row.id: row for row in rows}
        if to_snapshot_id is not None:
            target = by_id.get(to_snapshot_id)
            if target is None:
                raise ApiError(
                    "NOT_FOUND",
                    f"Inventory snapshot not found: {machine_id}/{to_snapshot_id}",
                )
        else:
            target = rows[0]
        if from_snapshot_id is not None:
            previous = by_id.get(from_snapshot_id)
            if previous is None:
                raise ApiError(
                    "NOT_FOUND",
                    f"Inventory snapshot not found: {machine_id}/{from_snapshot_id}",
                )
        else:
            index = next(idx for idx, row in enumerate(rows) if row.id == target.id)
            previous = rows[index + 1] if index + 1 < len(rows) else None
        if previous is None:
            return {
                "machine_id": machine.machine_id,
                "available": False,
                "from_snapshot_id": None,
                "to_snapshot_id": target.id,
                "sections": {},
                "drift": False,
                "network_drift": False,
            }
        before = _extract_network_catalog(previous.report)
        after = _extract_network_catalog(target.report)
        sections: dict[str, Any] = {}
        for section in NETWORK_CATALOG_SECTIONS:
            before_items = {
                self._canonical_section_item(section, item): item
                for item in before[section]
            }
            after_items = {
                self._canonical_section_item(section, item): item
                for item in after[section]
            }
            added = [
                after_items[key]
                for key in sorted(after_items.keys() - before_items.keys())
            ]
            removed = [
                before_items[key]
                for key in sorted(before_items.keys() - after_items.keys())
            ]
            changed = [
                {"before": before_items[key], "after": after_items[key]}
                for key in sorted(before_items.keys() & after_items.keys())
                if before_items[key] != after_items[key]
            ]
            sections[section] = {
                "added": added,
                "removed": removed,
                "changed": changed,
                "drift": bool(added or removed or changed),
            }
        drift = any(item["drift"] for item in sections.values())
        return {
            "machine_id": machine.machine_id,
            "available": True,
            "from_snapshot_id": previous.id,
            "to_snapshot_id": target.id,
            "sections": sections,
            "drift": drift,
            "network_drift": drift,
        }

    # ------------------------------------------------------------------ overview

    @staticmethod
    def _attack_stat_to_dict(row: NetworkAttackDailyStat) -> dict[str, Any]:
        return {
            "stat_id": row.id,
            "machine_id": row.machine_id,
            "day": row.day.isoformat(),
            "attempts": int(row.attempts or 0),
            "blocked": int(row.blocked or 0),
            "unique_sources": int(row.unique_sources or 0),
            "unique_blocked_sources": int(row.unique_blocked_sources or 0),
            "top_sources": row.top_sources if isinstance(row.top_sources, list) else [],
            "source_ips": row.source_ips if isinstance(row.source_ips, list) else [],
            "by_type": row.by_type if isinstance(row.by_type, dict) else {},
            "by_sensor": row.by_sensor if isinstance(row.by_sensor, dict) else {},
            "by_action": row.by_action if isinstance(row.by_action, dict) else {},
            "source": row.source,
            "collected_by": row.collected_by,
            "collected_at": isoformat_z(row.collected_at),
            "updated_at": isoformat_z(row.updated_at),
        }

    def record_attack_report(
        self,
        machine_id: str,
        payload: NetworkAttackReportCreate,
        *,
        actor: str,
        actor_role: str,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        machine = self._get_machine(machine_id)
        now = utcnow()
        daily_created = 0
        daily_updated = 0
        for item in payload.daily:
            row = self.session.scalar(
                select(NetworkAttackDailyStat).where(
                    NetworkAttackDailyStat.machine_id == machine.machine_id,
                    NetworkAttackDailyStat.day == item.day,
                )
            )
            fields: dict[str, Any] = {
                "attempts": int(item.attempts),
                "blocked": int(item.blocked),
                "unique_sources": int(item.unique_sources),
                "unique_blocked_sources": int(
                    item.unique_blocked_sources or 0
                ),
                "top_sources": [
                    {"ip": source.ip, "count": int(source.count)}
                    for source in item.top_sources
                ],
                "source_ips": list(item.source_ips),
                "by_type": dict(item.by_type),
                "by_sensor": dict(item.by_sensor),
                "by_action": dict(item.by_action),
                "source": payload.source,
                "collected_by": actor[:128],
                "collected_at": as_utc(payload.collected_at),
                "updated_at": now,
            }
            if row is None:
                row = NetworkAttackDailyStat(
                    machine_id=machine.machine_id, day=item.day, **fields
                )
                self.session.add(row)
                daily_created += 1
            else:
                for key, value in fields.items():
                    setattr(row, key, value)
                daily_updated += 1
        events_created = 0
        events_updated = 0
        for collected in payload.events:
            fingerprint = hashlib.sha256(
                canonical_json(
                    {"sensor": collected.sensor, "external_id": collected.external_id}
                ).encode("utf-8")
            ).hexdigest()
            existing = self.session.scalar(
                select(NetworkSecurityEvent).where(
                    NetworkSecurityEvent.fingerprint == fingerprint
                )
            )
            details = redact_data(
                {
                    **collected.details,
                    "external_id": collected.external_id,
                    "collected": True,
                    "machine_id": machine.machine_id,
                },
                max_string=512,
                max_items=100,
            )
            if existing is None:
                occurred_at = as_utc(collected.occurred_at)
                event = NetworkSecurityEvent(
                    event_id=f"NSE-{now.year}-{secrets.token_hex(5).upper()}",
                    external_id=collected.external_id,
                    fingerprint=fingerprint,
                    source=payload.source[:32],
                    sensor=collected.sensor,
                    event_type=redact_text(collected.event_type, max_length=128),
                    severity=collected.severity,
                    status="mitigated" if collected.action == "blocked" else "open",
                    action=collected.action,
                    src_ip=collected.src_ip,
                    dst_ip=collected.dst_ip,
                    dst_port=collected.dst_port,
                    protocol=collected.protocol,
                    machine_id=machine.machine_id,
                    target=machine.machine_id,
                    details=details,
                    occurred_at=occurred_at,
                    first_seen_at=occurred_at,
                    last_seen_at=occurred_at,
                    occurrences=max(1, int(collected.occurrences)),
                    created_by=actor[:128],
                    created_at=now,
                    updated_at=now,
                )
                self.session.add(event)
                self.session.flush()
                events_created += 1
            else:
                existing.occurrences = max(
                    int(existing.occurrences or 1), max(1, int(collected.occurrences))
                )
                previous_last = as_utc(existing.last_seen_at)
                existing.last_seen_at = max(previous_last, as_utc(collected.occurred_at))
                if _severity_rank(collected.severity) > _severity_rank(existing.severity):
                    existing.severity = collected.severity
                existing.details = details
                existing.updated_at = now
                events_updated += 1
        attempts_total = sum(int(item.attempts) for item in payload.daily)
        blocked_total = sum(int(item.blocked) for item in payload.daily)
        latest_daily = max(payload.daily, key=lambda item: item.day) if payload.daily else None
        event = record_platform_event(
            self.session,
            actor=actor,
            actor_role=actor_role,
            action="network_attack_report_ingested",
            resource_type="machine",
            resource_id=machine.machine_id,
            details={
                "source": payload.source,
                "collected_at": isoformat_z(payload.collected_at),
                "window_days": payload.window_days,
                "daily_created": daily_created,
                "daily_updated": daily_updated,
                "events_created": events_created,
                "events_updated": events_updated,
                "attempts_total": attempts_total,
                "blocked_total": blocked_total,
                "latest_day": latest_daily.day.isoformat() if latest_daily else None,
                "latest_unique_sources": (
                    int(latest_daily.unique_sources) if latest_daily else None
                ),
            },
            request_id=request_id,
        )
        self.session.commit()
        return {
            "machine_id": machine.machine_id,
            "source": payload.source,
            "recorded_at": isoformat_z(now),
            "daily_created": daily_created,
            "daily_updated": daily_updated,
            "events_created": events_created,
            "events_updated": events_updated,
            "totals": {
                "attempts": attempts_total,
                "blocked": blocked_total,
                "days": len(payload.daily),
            },
            "audit_event_id": event.id,
        }

    def list_attack_stats(
        self,
        *,
        machine_ids: frozenset[str] | None = None,
        machine_id: str | None = None,
        days: int = 7,
        limit: int = 200,
        offset: int = 0,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        current = as_utc(now or utcnow())
        days = max(1, min(int(days), 31))
        if machine_id:
            machine = self._get_machine(machine_id)
            if machine_ids is not None and machine.machine_id not in machine_ids:
                raise ApiError(
                    "FORBIDDEN",
                    "Machine is outside the user's machine scope",
                    details={"machine_id": machine_id},
                )
        start = current.date() - timedelta(days=days - 1)
        end = current.date()
        query = select(NetworkAttackDailyStat).where(
            NetworkAttackDailyStat.day >= start,
            NetworkAttackDailyStat.day <= end,
        )
        if machine_id:
            query = query.where(NetworkAttackDailyStat.machine_id == machine_id)
        if machine_ids is not None:
            query = query.where(
                NetworkAttackDailyStat.machine_id.in_(tuple(sorted(machine_ids)))
            )
        rows = self.session.scalars(
            query.order_by(
                NetworkAttackDailyStat.day.desc(),
                NetworkAttackDailyStat.machine_id.asc(),
            )
        ).all()
        dates = [
            (start + timedelta(days=index)).isoformat() for index in range(days)
        ]
        buckets: dict[str, dict[str, Any]] = {
            day: {
                "attempts": 0,
                "blocked": 0,
                "unique_sources": 0,
                "unique_blocked_sources": 0,
                "sources": set(),
                "truncated": False,
                "by_type": Counter(),
                "by_sensor": Counter(),
                "by_action": Counter(),
                "top_sources": Counter(),
                "collected_at": None,
            }
            for day in dates
        }
        machine_totals: dict[str, dict[str, Any]] = {}
        for row in rows:
            day = row.day.isoformat()
            bucket = buckets.get(day)
            if bucket is None:
                continue
            bucket["attempts"] += int(row.attempts or 0)
            bucket["blocked"] += int(row.blocked or 0)
            source_ips = row.source_ips if isinstance(row.source_ips, list) else []
            bucket["sources"].update(str(item) for item in source_ips)
            if int(row.unique_sources or 0) > len(source_ips):
                bucket["truncated"] = True
            if isinstance(row.by_type, dict):
                for key, value in row.by_type.items():
                    bucket["by_type"][str(key)] += int(value or 0)
            if isinstance(row.by_sensor, dict):
                for key, value in row.by_sensor.items():
                    bucket["by_sensor"][str(key)] += int(value or 0)
            if isinstance(row.by_action, dict):
                for key, value in row.by_action.items():
                    bucket["by_action"][str(key)] += int(value or 0)
            if isinstance(row.top_sources, list):
                for item in row.top_sources:
                    if isinstance(item, dict) and item.get("ip"):
                        bucket["top_sources"][str(item["ip"])] += int(
                            item.get("count") or 0
                        )
            collected_at = isoformat_z(row.collected_at)
            existing_collected = bucket["collected_at"]
            if existing_collected is None or collected_at > existing_collected:
                bucket["collected_at"] = collected_at
            machine_entry = machine_totals.setdefault(
                row.machine_id,
                {
                    "machine_id": row.machine_id,
                    "attempts": 0,
                    "blocked": 0,
                    "sources": set(),
                    "truncated": False,
                    "last_collected_at": None,
                    "latest_day": None,
                },
            )
            machine_entry["attempts"] += int(row.attempts or 0)
            machine_entry["blocked"] += int(row.blocked or 0)
            machine_entry["sources"].update(str(item) for item in source_ips)
            if int(row.unique_sources or 0) > len(source_ips):
                machine_entry["truncated"] = True
            if machine_entry["last_collected_at"] is None or collected_at > machine_entry["last_collected_at"]:
                machine_entry["last_collected_at"] = collected_at
                machine_entry["latest_day"] = day
        daily: list[dict[str, Any]] = []
        total_top_sources: Counter[str] = Counter()
        total_types: Counter[str] = Counter()
        total_attempts = 0
        total_blocked = 0
        for day in dates:
            bucket = buckets[day]
            unique_sources = (
                sum(
                    int(row.unique_sources or 0)
                    for row in rows
                    if row.day.isoformat() == day
                )
                if bucket["truncated"]
                else len(bucket["sources"])
            )
            unique_blocked = unique_sources if bucket["blocked"] > 0 else 0
            total_top_sources.update(bucket["top_sources"])
            total_types.update(bucket["by_type"])
            total_attempts += bucket["attempts"]
            total_blocked += bucket["blocked"]
            daily.append(
                {
                    "date": day,
                    "attempts": bucket["attempts"],
                    "blocked": bucket["blocked"],
                    "unique_sources": unique_sources,
                    "unique_blocked_sources": unique_blocked,
                    "by_type": dict(sorted(bucket["by_type"].items())),
                    "by_sensor": dict(sorted(bucket["by_sensor"].items())),
                    "by_action": dict(sorted(bucket["by_action"].items())),
                    "top_sources": [
                        {"ip": ip, "count": count}
                        for ip, count in bucket["top_sources"].most_common(10)
                    ],
                    "collected_at": bucket["collected_at"],
                }
            )
        today_entry = daily[-1]
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        items = [self._attack_stat_to_dict(row) for row in rows]
        page = items[offset : offset + limit]
        machines = [
            {
                "machine_id": machine_id_value,
                "attempts": entry["attempts"],
                "blocked": entry["blocked"],
                "unique_sources": (
                    sum(
                        int(row.unique_sources or 0)
                        for row in rows
                        if row.machine_id == machine_id_value
                    )
                    if entry["truncated"]
                    else len(entry["sources"])
                ),
                "last_collected_at": entry["last_collected_at"],
                "latest_day": entry["latest_day"],
            }
            for machine_id_value, entry in sorted(machine_totals.items())
        ]
        return {
            "schema_version": 1,
            "generated_at": isoformat_z(current),
            "scope": {
                "restricted": machine_ids is not None,
                "machine_ids": (
                    sorted(machine_ids) if machine_ids is not None else None
                ),
            },
            "machine_id": machine_id,
            "window_days": days,
            "start_date": start.isoformat(),
            "end_date": end.isoformat(),
            "daily": daily,
            "today": today_entry,
            "totals": {
                "attempts": total_attempts,
                "blocked": total_blocked,
                "days": days,
            },
            "top_sources": [
                {"label": label, "count": count}
                for label, count in total_top_sources.most_common(5)
            ],
            "top_event_types": [
                {"label": label, "count": count}
                for label, count in total_types.most_common(5)
            ],
            "machines": machines,
            "items": page,
            "total": len(items),
            "limit": limit,
            "offset": offset,
        }

    def overview(
        self, *, machine_ids: frozenset[str] | None = None
    ) -> dict[str, Any]:
        now = utcnow()
        event_query = select(NetworkSecurityEvent)
        if machine_ids is not None:
            event_query = event_query.where(
                NetworkSecurityEvent.machine_id.in_(tuple(sorted(machine_ids)))
            )
        events = self.session.scalars(event_query).all()
        by_status = {status: 0 for status in EVENT_STATUSES}
        by_severity = {severity: 0 for severity in SEVERITIES}
        active = 0
        high_risk_active = 0
        active_critical = 0
        active_high = 0
        latest_occurred: datetime | None = None
        source_counts: Counter[str] = Counter()
        type_counts: Counter[str] = Counter()
        for event in events:
            by_status[event.status] = by_status.get(event.status, 0) + 1
            by_severity[event.severity] = by_severity.get(event.severity, 0) + 1
            if event.src_ip:
                source_counts[event.src_ip] += 1
            type_counts[event.event_type] += 1
            if event.status in ACTIVE_EVENT_STATUSES:
                active += 1
                if event.severity in {"critical", "high"}:
                    high_risk_active += 1
                if event.severity == "critical":
                    active_critical += 1
                elif event.severity == "high":
                    active_high += 1
            occurred = as_utc(event.occurred_at)
            if latest_occurred is None or occurred > latest_occurred:
                latest_occurred = occurred
        start_date = (now - timedelta(days=6)).date()
        trend_dates = [
            (start_date + timedelta(days=offset)).isoformat() for offset in range(7)
        ]
        trend_counts: Counter[str] = Counter()
        for event in events:
            day = as_utc(event.occurred_at).date().isoformat()
            if day in trend_dates:
                trend_counts[day] += 1
        event_trend = [
            {"date": day, "count": int(trend_counts.get(day, 0))}
            for day in trend_dates
        ]

        block_rules = self.session.scalars(select(NetworkBlockRule)).all()
        block_counts = {status: 0 for status in BLOCK_STATUSES}
        for rule in block_rules:
            effective = self._block_effective_status(rule, now)
            block_counts[effective] = block_counts.get(effective, 0) + 1

        machines = self._machines(machine_ids)
        inventories = self._inventory_map([machine.machine_id for machine in machines])
        findings_by_severity = {severity: 0 for severity in SEVERITIES}
        findings_by_kind: Counter[str] = Counter()
        findings_total = 0
        high_risk_findings = 0
        for machine in machines:
            inventory = inventories.get(machine.machine_id)
            if inventory is None:
                continue
            report = inventory.report if isinstance(inventory.report, dict) else {}
            for finding in collect_machine_findings(
                machine.machine_id,
                report,
                received_at=inventory.received_at,
                now=now,
            ):
                findings_total += 1
                findings_by_severity[finding["severity"]] = (
                    findings_by_severity.get(finding["severity"], 0) + 1
                )
                findings_by_kind[finding["kind"]] += 1
                if finding["severity"] in {"critical", "high"}:
                    high_risk_findings += 1

        if active_critical or findings_by_severity.get("critical", 0) > 0:
            status = "critical"
        elif active_high or high_risk_findings:
            status = "high"
        elif active or findings_total:
            status = "medium"
        else:
            status = "normal"
        attack_stats = self.list_attack_stats(
            machine_ids=machine_ids,
            days=7,
            limit=1,
            now=now,
        )
        attack_window_blocked = int(attack_stats["totals"]["blocked"])
        if status == "normal" and (events or block_rules or attack_window_blocked):
            status = "low"
        elif status == "normal":
            status = "normal"

        return {
            "status": status,
            "scope": {
                "restricted": machine_ids is not None,
                "machine_ids": (
                    sorted(machine_ids) if machine_ids is not None else None
                ),
            },
            "events": {
                "total": len(events),
                "active": active,
                "high_risk_active": high_risk_active,
                "active_critical": active_critical,
                "active_high": active_high,
                "by_status": by_status,
                "by_severity": by_severity,
                "latest_occurred_at": isoformat_z(latest_occurred),
                "trend": event_trend,
                "top_sources": [
                    {"label": label, "count": count}
                    for label, count in source_counts.most_common(5)
                ],
                "top_event_types": [
                    {"label": label, "count": count}
                    for label, count in type_counts.most_common(5)
                ],
            },
            "blocklist": {
                "total": len(block_rules),
                **block_counts,
                "enforcement": ENFORCEMENT_MODE,
            },
            "exposure": {
                "machines_total": len(machines),
                "machines_with_inventory": len(
                    [m for m in machines if m.machine_id in inventories]
                ),
                "findings_total": findings_total,
                "high_risk_findings": high_risk_findings,
                "findings_by_severity": findings_by_severity,
                "findings_by_kind": dict(sorted(findings_by_kind.items())),
            },
            "attacks": {
                "window_days": attack_stats["window_days"],
                "start_date": attack_stats["start_date"],
                "end_date": attack_stats["end_date"],
                "today": {
                    key: attack_stats["today"][key]
                    for key in (
                        "date",
                        "attempts",
                        "blocked",
                        "unique_sources",
                        "unique_blocked_sources",
                    )
                },
                "window": {
                    "attempts": attack_stats["totals"]["attempts"],
                    "blocked": attack_stats["totals"]["blocked"],
                },
                "trend": [
                    {
                        "date": item["date"],
                        "attempts": item["attempts"],
                        "blocked": item["blocked"],
                        "unique_sources": item["unique_sources"],
                    }
                    for item in attack_stats["daily"]
                ],
                "top_sources": attack_stats["top_sources"],
                "top_event_types": attack_stats["top_event_types"],
                "machines_reporting": len(attack_stats["machines"]),
            },
        }
