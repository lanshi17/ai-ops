"""Machine registry, inventory reporting, and heartbeat domain service."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from aiops.domain.errors import ApiError
from aiops.infrastructure.config import Settings
from aiops.infrastructure.machine_config import ENV_NAME_RE, ENVIRONMENT_RE, MACHINE_ID_RE, MachineConfigError, MachineRegistry, load_machine_registry
from aiops.contracts.schemas import ResourceSnapshotCreate
from aiops.infrastructure.persistence.models import (
    Machine,
    MachineInventory,
    MachineInventorySnapshot,
    MachineResourceSnapshot,
)
from aiops.application.platform_audit import list_platform_events, record_platform_event
from aiops.infrastructure.execution.runners.base import HOST_RE
from aiops.infrastructure.security import as_utc, isoformat_z, redact_data, utcnow

TARGET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,255}$")
INVENTORY_TOP_LEVEL_KEYS = {
    "schema_version",
    "machine_id",
    "generated_at",
    "manifest",
    "policy",
    "policy_rule_count",
    "roots",
    "counts",
    "policy_categories",
    "unreadable_policy_categories",
    "manifest_scripts",
    "duplicate_groups",
    "action_catalog",
    "action_catalog_error",
    "scripts",
    "unreadable",
    "ok",
    "inventory_ok",
    "runtime_ok",
    "runtime_bindings",
    "secret_ok",
    "secret_scan",
    "services",
    "service_catalog",
    "listening_ports",
    "ports",
    "containers",
    "docker_containers",
    "certificates",
    "tls_certificates",
    "firewall_rules",
    "network_firewall_rules",
    "dependencies",
    "service_dependencies",
}
RUNTIME_BINDING_KEYS = {
    "schema_version",
    "generated_at",
    "inventory",
    "source_inventory",
    "references_count",
    "classification_counts",
    "uncovered_references",
    "references",
    "ok",
}
SECRET_SCAN_KEYS = {
    "schema_version",
    "generated_at",
    "scanned_files",
    "findings_count",
    "findings",
    "unreadable",
    "counts_by_severity",
    "counts_by_kind",
    "ok",
}
SECRET_FINDING_KEYS = {"path", "line", "kind", "key", "severity", "fingerprint"}
SECRET_UNREADABLE_KEYS = {"path", "error_type"}
UNREADABLE_KEYS = {"path", "error", "policy_category", "policy_reason"}
ACTION_CATALOG_KEYS = {
    "name",
    "description",
    "timeout_seconds",
    "retry_policy",
    "idempotency_key",
    "health_check",
    "risk_level",
    "requires_human",
    "auto_execute",
    "read_only",
    "deduplicate",
    "targets",
    "category",
    "source_script",
    "schema",
    "machine_id",
    "manifest_reference",
    "rollback_action",
    "pre_check_action",
    "post_check_action",
}
SNAPSHOT_RETENTION = 20
RESOURCE_SNAPSHOT_RETENTION = 2000
SCRIPT_DIFF_FIELDS = (
    "status",
    "policy_category",
    "policy_reason",
    "sha256",
    "duplicate_count",
    "executable",
)
MANIFEST_DIFF_FIELDS = (
    "status",
    "expected_sha256",
    "actual_sha256",
    "reference",
    "source",
    "category",
    "path",
)


def compute_inventory_diff(
    previous: dict[str, Any] | None,
    current: dict[str, Any],
) -> dict[str, Any]:
    """Compare two sanitized inventory reports for change tracking."""

    empty = {
        "available": previous is not None,
        "first_report": previous is None,
        "changed": False,
        "scripts_added": [],
        "scripts_removed": [],
        "scripts_status_changed": [],
        "scripts_metadata_changed": [],
        "manifest_added": [],
        "manifest_removed": [],
        "manifest_changed": [],
        "action_catalog_added": [],
        "action_catalog_removed": [],
        "action_catalog_changed": [],
        "counts_changes": [],
        "runtime_ok_changed": False,
        "masked_scan_ok_changed": False,
    }
    if previous is None:
        empty["summary"] = {
            "available": False,
            "first_report": True,
            "changed": False,
            "scripts_added": 0,
            "scripts_removed": 0,
            "scripts_status_changed": 0,
            "scripts_metadata_changed": 0,
            "manifest_added": 0,
            "manifest_removed": 0,
            "manifest_changed": 0,
            "action_catalog_added": 0,
            "action_catalog_removed": 0,
            "action_catalog_changed": 0,
            "counts_changes": 0,
            "runtime_ok_changed": False,
            "masked_scan_ok_changed": False,
        }
        return empty

    def field_map(
        report: dict[str, Any],
        list_key: str,
        id_key: str,
        fields: tuple[str, ...],
    ) -> dict[str, dict[str, Any]]:
        return {
            str(item.get(id_key)): {field: item.get(field) for field in fields}
            for item in report.get(list_key, [])
            if isinstance(item, dict) and item.get(id_key)
        }

    def describe_change(
        previous_item: dict[str, Any],
        current_item: dict[str, Any],
        fields: tuple[str, ...],
    ) -> dict[str, Any] | None:
        changed_fields = [
            field
            for field in fields
            if previous_item.get(field) != current_item.get(field)
        ]
        if not changed_fields:
            return None
        return {
            "fields": changed_fields,
            "from": {field: previous_item.get(field) for field in changed_fields},
            "to": {field: current_item.get(field) for field in changed_fields},
        }

    prev_scripts = field_map(previous, "scripts", "path", SCRIPT_DIFF_FIELDS)
    cur_scripts = field_map(current, "scripts", "path", SCRIPT_DIFF_FIELDS)
    scripts_added = sorted(set(cur_scripts) - set(prev_scripts))
    scripts_removed = sorted(set(prev_scripts) - set(cur_scripts))
    scripts_status_changed: list[dict[str, Any]] = []
    scripts_metadata_changed: list[dict[str, Any]] = []
    for path in sorted(set(prev_scripts) & set(cur_scripts)):
        old_status = prev_scripts[path].get("status")
        new_status = cur_scripts[path].get("status")
        if old_status != new_status:
            scripts_status_changed.append(
                {"path": path, "from": old_status, "to": new_status}
            )
        metadata_change = describe_change(
            prev_scripts[path],
            cur_scripts[path],
            tuple(field for field in SCRIPT_DIFF_FIELDS if field != "status"),
        )
        if metadata_change is not None:
            scripts_metadata_changed.append(
                {"path": path, **metadata_change}
            )
    prev_manifest = field_map(
        previous, "manifest_scripts", "action", MANIFEST_DIFF_FIELDS
    )
    cur_manifest = field_map(current, "manifest_scripts", "action", MANIFEST_DIFF_FIELDS)
    manifest_added = sorted(set(cur_manifest) - set(prev_manifest))
    manifest_removed = sorted(set(prev_manifest) - set(cur_manifest))
    manifest_changed: list[dict[str, Any]] = []
    for action in sorted(set(prev_manifest) & set(cur_manifest)):
        manifest_change = describe_change(
            prev_manifest[action], cur_manifest[action], MANIFEST_DIFF_FIELDS
        )
        if manifest_change is not None:
            manifest_changed.append({"action": action, **manifest_change})

    def catalog_map(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
        result: dict[str, dict[str, Any]] = {}
        for item in report.get("action_catalog", []):
            if not isinstance(item, dict) or not item.get("name"):
                continue
            result[str(item["name"])] = {
                key: value
                for key, value in item.items()
                if key != "machine_id"
            }
        return result

    prev_catalog = catalog_map(previous)
    cur_catalog = catalog_map(current)
    catalog_added = sorted(set(cur_catalog) - set(prev_catalog))
    catalog_removed = sorted(set(prev_catalog) - set(cur_catalog))
    catalog_changed: list[dict[str, Any]] = []
    for name in sorted(set(prev_catalog) & set(cur_catalog)):
        old_item = prev_catalog[name]
        new_item = cur_catalog[name]
        changed_fields = sorted(
            key
            for key in set(old_item) | set(new_item)
            if old_item.get(key) != new_item.get(key)
        )
        if changed_fields:
            catalog_changed.append(
                {"name": name, "changed_fields": changed_fields}
            )
    prev_counts = previous.get("counts") if isinstance(previous.get("counts"), dict) else {}
    cur_counts = current.get("counts") if isinstance(current.get("counts"), dict) else {}
    counts_changes = [
        {"key": key, "from": prev_counts.get(key), "to": cur_counts.get(key)}
        for key in sorted(set(prev_counts) | set(cur_counts))
        if prev_counts.get(key) != cur_counts.get(key)
    ]
    runtime_changed = previous.get("runtime_ok") != current.get("runtime_ok")
    masked_changed = previous.get("secret_ok") != current.get("secret_ok")
    changed = bool(
        scripts_added
        or scripts_removed
        or scripts_status_changed
        or scripts_metadata_changed
        or manifest_added
        or manifest_removed
        or manifest_changed
        or catalog_added
        or catalog_removed
        or catalog_changed
        or counts_changes
        or runtime_changed
        or masked_changed
    )
    result = {
        "available": True,
        "first_report": False,
        "changed": changed,
        "scripts_added": scripts_added,
        "scripts_removed": scripts_removed,
        "scripts_status_changed": scripts_status_changed,
        "scripts_metadata_changed": scripts_metadata_changed,
        "manifest_added": manifest_added,
        "manifest_removed": manifest_removed,
        "manifest_changed": manifest_changed,
        "action_catalog_added": catalog_added,
        "action_catalog_removed": catalog_removed,
        "action_catalog_changed": catalog_changed,
        "counts_changes": counts_changes,
        "runtime_ok_changed": runtime_changed,
        "masked_scan_ok_changed": masked_changed,
    }
    result["summary"] = {
        "available": True,
        "first_report": False,
        "changed": changed,
        "scripts_added": len(scripts_added),
        "scripts_removed": len(scripts_removed),
        "scripts_status_changed": len(scripts_status_changed),
        "scripts_metadata_changed": len(scripts_metadata_changed),
        "manifest_added": len(manifest_added),
        "manifest_removed": len(manifest_removed),
        "manifest_changed": len(manifest_changed),
        "action_catalog_added": len(catalog_added),
        "action_catalog_removed": len(catalog_removed),
        "action_catalog_changed": len(catalog_changed),
        "counts_changes": len(counts_changes),
        "runtime_ok_changed": runtime_changed,
        "masked_scan_ok_changed": masked_changed,
    }
    return result


def _clean_text(value: Any, field_name: str, *, max_length: int = 256) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ApiError("VALIDATION_ERROR", f"{field_name} must be a non-empty string")
    text = value.strip()
    if any(ord(char) < 32 or ord(char) == 127 for char in text):
        raise ApiError("VALIDATION_ERROR", f"{field_name} must not contain control characters")
    if len(text) > max_length:
        raise ApiError("VALIDATION_ERROR", f"{field_name} exceeds {max_length} characters")
    return text


def _string_list(value: Any, field_name: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ApiError("VALIDATION_ERROR", f"{field_name} must be a list of strings")
    items: list[str] = []
    for item in value:
        text = _clean_text(item, field_name, max_length=64)
        if text not in items:
            items.append(text)
    return items


def machine_status(machine: Machine, *, offline_seconds: int = 300, now: datetime | None = None) -> str:
    if not machine.enabled:
        return "disabled"
    if machine.last_seen_at is None:
        return "registered"
    current = now or utcnow()
    if as_utc(machine.last_seen_at) >= current - timedelta(seconds=max(1, int(offline_seconds))):
        return "online"
    return "offline"


class MachineService:
    def __init__(self, session: Session, *, offline_seconds: int = 300) -> None:
        self.session = session
        self.offline_seconds = offline_seconds

    def _get_machine(self, machine_id: str) -> Machine:
        machine = self.session.scalar(select(Machine).where(Machine.machine_id == machine_id))
        if machine is None:
            raise ApiError("MACHINE_NOT_FOUND", f"Machine not found: {machine_id}")
        return machine

    def _inventory_for(self, machine_id: str) -> MachineInventory | None:
        return self.session.scalar(
            select(MachineInventory).where(MachineInventory.machine_id == machine_id)
        )

    @staticmethod
    def _inventory_summary(inventory: MachineInventory | None) -> dict[str, Any] | None:
        if inventory is None:
            return None
        report = inventory.report if isinstance(inventory.report, dict) else {}
        runtime = report.get("runtime_bindings")
        runtime_dict = runtime if isinstance(runtime, dict) else None
        secret_scan = report.get("secret_scan")
        secret_dict = secret_scan if isinstance(secret_scan, dict) else None
        return {
            "schema_version": inventory.schema_version,
            "generated_at": inventory.generated_at,
            "received_at": isoformat_z(inventory.received_at),
            "uploaded_by": inventory.uploaded_by,
            "ok": bool(inventory.ok),
            "inventory_ok": report.get("inventory_ok", bool(inventory.ok)),
            "runtime_ok": report.get("runtime_ok"),
            "runtime_uncovered_count": (
                len(runtime_dict.get("uncovered_references", []))
                if runtime_dict is not None
                else None
            ),
            "secret_ok": report.get("secret_ok"),
            "secret_findings_count": (
                secret_dict.get("findings_count")
                if secret_dict is not None
                else None
            ),
            "secret_unreadable_count": (
                len(secret_dict.get("unreadable", []))
                if secret_dict is not None
                else None
            ),
            "counts": inventory.counts,
            "policy_categories": inventory.policy_categories,
            "unreadable_count": len(report.get("unreadable", []))
            if isinstance(report.get("unreadable"), list)
            else None,
            "unreadable_policy_categories": report.get(
                "unreadable_policy_categories", {}
            ),
            "action_catalog_count": len(report.get("action_catalog", []))
            if isinstance(report.get("action_catalog"), list)
            else None,
            "policy": inventory.policy,
            "policy_rule_count": inventory.policy_rule_count,
        }

    def machine_to_dict(self, machine: Machine, inventory: MachineInventory | None = None) -> dict[str, Any]:
        return {
            "machine_id": machine.machine_id,
            "name": machine.name,
            "address": machine.address,
            "transport": machine.transport,
            "environment": machine.environment,
            "tags": list(machine.tags or []),
            "aliases": list(machine.aliases or []),
            "enabled": bool(machine.enabled),
            "status": machine_status(machine, offline_seconds=self.offline_seconds),
            "description": machine.description,
            "ssh_user": machine.ssh_user,
            "ssh_port": machine.ssh_port,
            "ssh_key_env": machine.ssh_key_env,
            "manifest_path": machine.manifest_path,
            "registered_via": machine.registered_via,
            "created_at": isoformat_z(machine.created_at),
            "updated_at": isoformat_z(machine.updated_at),
            "last_seen_at": isoformat_z(machine.last_seen_at),
            "latest_inventory": self._inventory_summary(inventory),
        }

    def _check_identifier_conflicts(self, candidate: Machine) -> None:
        identifiers = {
            candidate.machine_id,
            candidate.name,
            candidate.address,
            *(candidate.aliases or []),
        }
        for existing in self.session.scalars(select(Machine)).all():
            if existing is candidate:
                continue
            existing_ids = {
                existing.machine_id,
                existing.name,
                existing.address,
                *(existing.aliases or []),
            }
            overlap = sorted(identifiers & existing_ids)
            if overlap:
                raise ApiError(
                    "CONFLICT",
                    f"Machine identifier already used by {existing.machine_id}: {', '.join(overlap)}",
                )

    def resolve(self, identifier: str) -> Machine | None:
        for machine in self.session.scalars(select(Machine)).all():
            identifiers = {
                machine.machine_id,
                machine.name,
                machine.address,
                *(machine.aliases or []),
            }
            if identifier in identifiers:
                return machine
        return None

    def list_machines(
        self,
        *,
        enabled: bool | None = None,
        transport: str | None = None,
        environment: str | None = None,
        tag: str | None = None,
        q: str | None = None,
        status: str | None = None,
        machine_ids: frozenset[str] | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        status_filter = (status or "").strip().lower() or None
        if status_filter is not None and status_filter not in {
            "online",
            "offline",
            "registered",
            "disabled",
        }:
            raise ApiError(
                "VALIDATION_ERROR",
                "status must be one of online, offline, registered, disabled",
            )
        query = (q or "").strip().lower()
        if len(query) > 200:
            raise ApiError("VALIDATION_ERROR", "q must be at most 200 characters")
        inventories = {
            row.machine_id: row
            for row in self.session.scalars(select(MachineInventory)).all()
        }
        items: list[dict[str, Any]] = []
        for machine in self.session.scalars(
            select(Machine).order_by(Machine.machine_id.asc())
        ).all():
            if machine_ids is not None and machine.machine_id not in machine_ids:
                continue
            if enabled is not None and bool(machine.enabled) != enabled:
                continue
            if transport and machine.transport != transport:
                continue
            if environment and machine.environment != environment:
                continue
            if tag and tag not in (machine.tags or []):
                continue
            if status_filter and machine_status(
                machine, offline_seconds=self.offline_seconds
            ) != status_filter:
                continue
            if query:
                haystack = " ".join(
                    part
                    for part in [
                        machine.machine_id,
                        machine.name,
                        machine.address,
                        machine.environment,
                        *(machine.tags or []),
                        *(machine.aliases or []),
                    ]
                    if part
                ).lower()
                if query not in haystack:
                    continue
            items.append(self.machine_to_dict(machine, inventories.get(machine.machine_id)))
        total = len(items)
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        page = items[offset : offset + limit]
        return {
            "items": page,
            "machines": page,
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    def get_machine(self, machine_id: str) -> dict[str, Any]:
        machine = self._get_machine(machine_id)
        machine_dict = self.machine_to_dict(machine, self._inventory_for(machine.machine_id))
        return {**machine_dict, "machine": machine_dict}

    def create_machine(
        self,
        *,
        machine_id: str,
        name: str | None,
        address: str | None,
        transport: str,
        environment: str = "production",
        tags: list[str] | None = None,
        aliases: list[str] | None = None,
        enabled: bool = True,
        description: str | None = None,
        ssh_user: str | None = None,
        ssh_port: int = 22,
        ssh_key_env: str | None = None,
        manifest_path: str | None = None,
        actor: str,
        actor_role: str,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(machine_id, str) or not MACHINE_ID_RE.fullmatch(machine_id):
            raise ApiError(
                "VALIDATION_ERROR",
                f"machine_id must match {MACHINE_ID_RE.pattern}",
            )
        if transport not in {"local", "ssh"}:
            raise ApiError("VALIDATION_ERROR", "transport must be local or ssh")
        clean_name = _clean_text(name or machine_id, "name", max_length=128)
        clean_address = _clean_text(
            address or ("localhost" if transport == "local" else ""),
            "address",
            max_length=255,
        )
        if not HOST_RE.fullmatch(clean_address):
            raise ApiError("VALIDATION_ERROR", "address is not a valid host")
        clean_environment = _clean_text(environment or "production", "environment", max_length=64)
        if not ENVIRONMENT_RE.fullmatch(clean_environment):
            raise ApiError("VALIDATION_ERROR", "environment must match ^[a-z0-9][a-z0-9_.-]{0,63}$")
        clean_tags = _string_list(tags, "tags")
        clean_aliases = _string_list(aliases, "aliases")
        for alias in clean_aliases:
            if not TARGET_RE.fullmatch(alias):
                raise ApiError("VALIDATION_ERROR", f"invalid alias: {alias}")
        clean_description = (
            _clean_text(description, "description", max_length=2000) if description is not None else None
        )
        clean_ssh_user = _clean_text(ssh_user, "ssh_user", max_length=128) if ssh_user is not None else None
        if isinstance(ssh_port, bool) or not isinstance(ssh_port, int) or not 1 <= ssh_port <= 65535:
            raise ApiError("VALIDATION_ERROR", "ssh_port must be between 1 and 65535")
        if ssh_key_env is not None and (
            not isinstance(ssh_key_env, str) or not ENV_NAME_RE.fullmatch(ssh_key_env)
        ):
            raise ApiError("VALIDATION_ERROR", "ssh_key_env must be an environment variable name")
        clean_manifest = (
            _clean_text(manifest_path, "manifest_path", max_length=1024)
            if manifest_path is not None
            else None
        )
        machine = Machine(
            machine_id=machine_id,
            name=clean_name,
            address=clean_address,
            transport=transport,
            environment=clean_environment,
            tags=clean_tags,
            aliases=clean_aliases,
            enabled=bool(enabled),
            description=clean_description,
            ssh_user=clean_ssh_user,
            ssh_port=ssh_port,
            ssh_key_env=ssh_key_env,
            manifest_path=clean_manifest,
            registered_via="api",
            created_at=utcnow(),
            updated_at=utcnow(),
        )
        self._check_identifier_conflicts(machine)
        self.session.add(machine)
        self.session.flush()
        event = record_platform_event(
            self.session,
            actor=actor,
            actor_role=actor_role,
            action="machine_registered",
            resource_type="machine",
            resource_id=machine.machine_id,
            details={
                "name": machine.name,
                "address": machine.address,
                "transport": machine.transport,
                "environment": machine.environment,
            },
            request_id=request_id,
        )
        self.session.commit()
        machine_dict = self.machine_to_dict(machine)
        return {
            **machine_dict,
            "machine": machine_dict,
            "audit_event_id": event.id,
            "idempotent": False,
        }

    def update_machine(
        self,
        machine_id: str,
        *,
        name: str | None = None,
        description: str | None = None,
        enabled: bool | None = None,
        environment: str | None = None,
        tags: list[str] | None = None,
        aliases: list[str] | None = None,
        address: str | None = None,
        transport: str | None = None,
        ssh_user: str | None = None,
        ssh_port: int | None = None,
        ssh_key_env: str | None = None,
        manifest_path: str | None = None,
        actor: str,
        actor_role: str,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        machine = self._get_machine(machine_id)
        changes: dict[str, Any] = {}
        if name is not None:
            clean_name = _clean_text(name, "name", max_length=128)
            if clean_name != machine.name:
                changes["name"] = {"from": machine.name, "to": clean_name}
                machine.name = clean_name
        if description is not None:
            clean_description = _clean_text(description, "description", max_length=2000)
            if clean_description != machine.description:
                changes["description"] = {"from": machine.description, "to": clean_description}
                machine.description = clean_description
        if enabled is not None and bool(enabled) != bool(machine.enabled):
            changes["enabled"] = {"from": bool(machine.enabled), "to": bool(enabled)}
            machine.enabled = bool(enabled)
        if environment is not None:
            clean_environment = _clean_text(environment, "environment", max_length=64)
            if not ENVIRONMENT_RE.fullmatch(clean_environment):
                raise ApiError(
                    "VALIDATION_ERROR",
                    "environment must match ^[a-z0-9][a-z0-9_.-]{0,63}$",
                )
            if clean_environment != machine.environment:
                changes["environment"] = {"from": machine.environment, "to": clean_environment}
                machine.environment = clean_environment
        if tags is not None:
            clean_tags = _string_list(tags, "tags")
            if clean_tags != list(machine.tags or []):
                changes["tags"] = {"from": list(machine.tags or []), "to": clean_tags}
                machine.tags = clean_tags
        if aliases is not None:
            clean_aliases = _string_list(aliases, "aliases")
            for alias in clean_aliases:
                if not TARGET_RE.fullmatch(alias):
                    raise ApiError("VALIDATION_ERROR", f"invalid alias: {alias}")
            if clean_aliases != list(machine.aliases or []):
                changes["aliases"] = {"from": list(machine.aliases or []), "to": clean_aliases}
                previous = list(machine.aliases or [])
                machine.aliases = clean_aliases
                try:
                    self._check_identifier_conflicts(machine)
                except ApiError:
                    machine.aliases = previous
                    raise
        if address is not None:
            clean_address = _clean_text(address, "address", max_length=255)
            if not HOST_RE.fullmatch(clean_address):
                raise ApiError("VALIDATION_ERROR", "address is not a valid host")
            if clean_address != machine.address:
                changes["address"] = {"from": machine.address, "to": clean_address}
                machine.address = clean_address
        if transport is not None:
            if transport not in {"local", "ssh"}:
                raise ApiError("VALIDATION_ERROR", "transport must be local or ssh")
            if transport != machine.transport:
                changes["transport"] = {"from": machine.transport, "to": transport}
                machine.transport = transport
        if ssh_user is not None:
            clean_ssh_user = _clean_text(ssh_user, "ssh_user", max_length=128)
            if clean_ssh_user != machine.ssh_user:
                changes["ssh_user"] = {"from": machine.ssh_user, "to": clean_ssh_user}
                machine.ssh_user = clean_ssh_user
        if ssh_port is not None:
            if isinstance(ssh_port, bool) or not isinstance(ssh_port, int) or not 1 <= ssh_port <= 65535:
                raise ApiError("VALIDATION_ERROR", "ssh_port must be between 1 and 65535")
            if ssh_port != machine.ssh_port:
                changes["ssh_port"] = {"from": machine.ssh_port, "to": ssh_port}
                machine.ssh_port = ssh_port
        if ssh_key_env is not None:
            if not isinstance(ssh_key_env, str) or not ENV_NAME_RE.fullmatch(ssh_key_env):
                raise ApiError("VALIDATION_ERROR", "ssh_key_env must be an environment variable name")
            if ssh_key_env != machine.ssh_key_env:
                changes["ssh_key_env"] = {"from": machine.ssh_key_env, "to": ssh_key_env}
                machine.ssh_key_env = ssh_key_env
        if manifest_path is not None:
            clean_manifest = _clean_text(manifest_path, "manifest_path", max_length=1024)
            if clean_manifest != machine.manifest_path:
                changes["manifest_path"] = {"from": machine.manifest_path, "to": clean_manifest}
                machine.manifest_path = clean_manifest
        if not changes:
            machine_dict = self.machine_to_dict(
                machine, self._inventory_for(machine.machine_id)
            )
            return {**machine_dict, "machine": machine_dict, "idempotent": True}
        self._check_identifier_conflicts(machine)
        machine.updated_at = utcnow()
        event = record_platform_event(
            self.session,
            actor=actor,
            actor_role=actor_role,
            action="machine_updated",
            resource_type="machine",
            resource_id=machine.machine_id,
            details={"changes": changes},
            request_id=request_id,
        )
        self.session.commit()
        machine_dict = self.machine_to_dict(
            machine, self._inventory_for(machine.machine_id)
        )
        return {
            **machine_dict,
            "machine": machine_dict,
            "audit_event_id": event.id,
            "idempotent": False,
        }

    def heartbeat(self, machine_id: str) -> dict[str, Any]:
        machine = self._get_machine(machine_id)
        machine.last_seen_at = utcnow()
        self.session.commit()
        machine_dict = self.machine_to_dict(
            machine, self._inventory_for(machine.machine_id)
        )
        return {**machine_dict, "machine": machine_dict, "heartbeat": True}

    @staticmethod
    def _validate_inventory_payload(
        payload: Any,
        *,
        machine_id: str,
        max_bytes: int,
    ) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise ApiError("VALIDATION_ERROR", "Inventory report must be a JSON object")
        try:
            size = len(json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        except (TypeError, ValueError) as exc:
            raise ApiError("VALIDATION_ERROR", "Inventory report must be JSON-serializable") from exc
        if size > max_bytes:
            raise ApiError(
                "REQUEST_TOO_LARGE",
                "Inventory report exceeds configured limit",
                details={"max_bytes": max_bytes},
            )
        if payload.get("schema_version") != 1:
            raise ApiError("VALIDATION_ERROR", "inventory schema_version must be 1")
        unknown = set(payload) - INVENTORY_TOP_LEVEL_KEYS
        if unknown:
            raise ApiError(
                "VALIDATION_ERROR",
                "inventory report contains unknown fields",
                details={"unknown": sorted(unknown)},
            )
        report_machine = payload.get("machine_id")
        if report_machine is not None and report_machine != machine_id:
            raise ApiError(
                "VALIDATION_ERROR",
                "inventory machine_id does not match the request path",
            )
        counts = payload.get("counts")
        if not isinstance(counts, dict):
            raise ApiError("VALIDATION_ERROR", "inventory counts must be an object")
        clean_counts: dict[str, int] = {}
        for key, value in counts.items():
            if not isinstance(key, str) or not key:
                raise ApiError("VALIDATION_ERROR", "inventory count keys must be non-empty strings")
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ApiError("VALIDATION_ERROR", "inventory count values must be non-negative integers")
            clean_counts[key] = value
        policy_categories = payload.get("policy_categories", {})
        if not isinstance(policy_categories, dict) or not all(
            isinstance(key, str) and isinstance(value, int) and not isinstance(value, bool) and value >= 0
            for key, value in policy_categories.items()
        ):
            raise ApiError(
                "VALIDATION_ERROR",
                "inventory policy_categories must map strings to non-negative integers",
            )
        unreadable_policy_categories = payload.get("unreadable_policy_categories", {})
        if not isinstance(unreadable_policy_categories, dict) or not all(
            isinstance(key, str)
            and isinstance(value, int)
            and not isinstance(value, bool)
            and value >= 0
            for key, value in unreadable_policy_categories.items()
        ):
            raise ApiError(
                "VALIDATION_ERROR",
                "inventory unreadable_policy_categories must map strings to non-negative integers",
            )
        policy_rule_count = payload.get("policy_rule_count", 0)
        if isinstance(policy_rule_count, bool) or not isinstance(policy_rule_count, int) or policy_rule_count < 0:
            raise ApiError("VALIDATION_ERROR", "policy_rule_count must be a non-negative integer")
        for optional_text_key in ("manifest", "policy", "generated_at"):
            value = payload.get(optional_text_key)
            if value is not None and not isinstance(value, str):
                raise ApiError(
                    "VALIDATION_ERROR",
                    f"inventory {optional_text_key} must be a string or null",
                )
        roots = payload.get("roots", [])
        if not isinstance(roots, list) or not all(isinstance(item, str) for item in roots):
            raise ApiError("VALIDATION_ERROR", "inventory roots must be a list of strings")
        duplicate_groups = payload.get("duplicate_groups", [])
        if not isinstance(duplicate_groups, list) or not all(
            isinstance(item, dict) for item in duplicate_groups
        ):
            raise ApiError(
                "VALIDATION_ERROR", "inventory duplicate_groups must be a list of objects"
            )
        action_catalog = payload.get("action_catalog", [])
        if not isinstance(action_catalog, list):
            raise ApiError(
                "VALIDATION_ERROR", "inventory action_catalog must be a list"
            )
        action_catalog_selected: list[dict[str, Any]] = []
        for item in action_catalog:
            if not isinstance(item, dict):
                raise ApiError(
                    "VALIDATION_ERROR",
                    "inventory action_catalog entries must be objects",
                )
            unknown_catalog = set(item) - ACTION_CATALOG_KEYS
            if unknown_catalog:
                raise ApiError(
                    "VALIDATION_ERROR",
                    "inventory action_catalog entry contains unknown fields",
                    details={"unknown": sorted(unknown_catalog)},
                )
            if not isinstance(item.get("name"), str) or not item["name"]:
                raise ApiError(
                    "VALIDATION_ERROR",
                    "inventory action_catalog entry requires name",
                )
            catalog_machine = item.get("machine_id")
            if catalog_machine is not None and catalog_machine != machine_id:
                raise ApiError(
                    "VALIDATION_ERROR",
                    "inventory action_catalog machine_id must match inventory machine_id",
                )
            for catalog_text_key in ("machine_id", "manifest_reference"):
                if catalog_text_key in item and not isinstance(
                    item[catalog_text_key], str
                ):
                    raise ApiError(
                        "VALIDATION_ERROR",
                        f"inventory action_catalog {catalog_text_key} must be a string",
                    )
            for boolean_key in (
                "health_check",
                "requires_human",
                "auto_execute",
                "read_only",
                "deduplicate",
            ):
                if boolean_key in item and not isinstance(item[boolean_key], bool):
                    raise ApiError(
                        "VALIDATION_ERROR",
                        f"inventory action_catalog {boolean_key} must be a boolean",
                    )
            if "schema" in item and not isinstance(item["schema"], dict):
                raise ApiError(
                    "VALIDATION_ERROR",
                    "inventory action_catalog schema must be an object",
                )
            if "retry_policy" in item and not isinstance(item["retry_policy"], dict):
                raise ApiError(
                    "VALIDATION_ERROR",
                    "inventory action_catalog retry_policy must be an object",
                )
            if "timeout_seconds" in item:
                timeout = item["timeout_seconds"]
                if (
                    isinstance(timeout, bool)
                    or not isinstance(timeout, (int, float))
                    or timeout <= 0
                ):
                    raise ApiError(
                        "VALIDATION_ERROR",
                        "inventory action_catalog timeout_seconds must be positive",
                    )
            if "targets" in item and item["targets"] is not None:
                targets = item["targets"]
                if not isinstance(targets, list) or not all(
                    isinstance(target, str) for target in targets
                ):
                    raise ApiError(
                        "VALIDATION_ERROR",
                        "inventory action_catalog targets must be a list of strings or null",
                    )
            for text_key in (
                "description",
                "risk_level",
                "category",
            ):
                if text_key in item and not isinstance(item[text_key], str):
                    raise ApiError(
                        "VALIDATION_ERROR",
                        f"inventory action_catalog {text_key} must be a string",
                    )
            for nullable_text_key in (
                "idempotency_key",
                "source_script",
                "rollback_action",
                "pre_check_action",
                "post_check_action",
            ):
                if nullable_text_key in item and item[nullable_text_key] is not None and not isinstance(
                    item[nullable_text_key], str
                ):
                    raise ApiError(
                        "VALIDATION_ERROR",
                        f"inventory action_catalog {nullable_text_key} must be a string or null",
                    )
            action_catalog_selected.append(dict(item))
        action_catalog_error = payload.get("action_catalog_error")
        if action_catalog_error is not None and not isinstance(action_catalog_error, str):
            raise ApiError(
                "VALIDATION_ERROR",
                "inventory action_catalog_error must be a string or null",
            )
        for list_key in ("manifest_scripts", "scripts", "unreadable"):
            entries = payload.get(list_key)
            if entries is None and list_key in {"scripts", "manifest_scripts"}:
                raise ApiError("VALIDATION_ERROR", f"inventory {list_key} must be a list")
            if entries is None:
                continue
            if not isinstance(entries, list):
                raise ApiError("VALIDATION_ERROR", f"inventory {list_key} must be a list")
            for entry in entries:
                if not isinstance(entry, dict):
                    raise ApiError("VALIDATION_ERROR", f"inventory {list_key} entries must be objects")
                if not isinstance(entry.get("path"), str) or not entry["path"]:
                    raise ApiError("VALIDATION_ERROR", f"inventory {list_key} entry requires path")
                if list_key == "unreadable":
                    unknown_unreadable = set(entry) - UNREADABLE_KEYS
                    if unknown_unreadable:
                        raise ApiError(
                            "VALIDATION_ERROR",
                            "inventory unreadable entry contains unknown fields",
                            details={"unknown": sorted(unknown_unreadable)},
                        )
                if list_key != "unreadable" and (
                    not isinstance(entry.get("status"), str) or not entry["status"]
                ):
                    raise ApiError("VALIDATION_ERROR", f"inventory {list_key} entry requires status")
        ok = payload.get("ok")
        if not isinstance(ok, bool):
            raise ApiError("VALIDATION_ERROR", "inventory ok must be a boolean")
        inventory_ok = payload.get("inventory_ok", ok)
        if not isinstance(inventory_ok, bool):
            raise ApiError("VALIDATION_ERROR", "inventory_ok must be a boolean")
        runtime_ok = payload.get("runtime_ok")
        if runtime_ok is not None and not isinstance(runtime_ok, bool):
            raise ApiError("VALIDATION_ERROR", "runtime_ok must be a boolean or null")
        runtime_bindings = payload.get("runtime_bindings")
        runtime_selected: dict[str, Any] | None = None
        if runtime_bindings is not None:
            if not isinstance(runtime_bindings, dict):
                raise ApiError(
                    "VALIDATION_ERROR", "runtime_bindings must be an object or null"
                )
            unknown_runtime = set(runtime_bindings) - RUNTIME_BINDING_KEYS
            if unknown_runtime:
                raise ApiError(
                    "VALIDATION_ERROR",
                    "runtime_bindings contains unknown fields",
                    details={"unknown": sorted(unknown_runtime)},
                )
            if runtime_bindings.get("schema_version") != 1:
                raise ApiError(
                    "VALIDATION_ERROR", "runtime_bindings schema_version must be 1"
                )
            runtime_binding_ok = runtime_bindings.get("ok")
            if not isinstance(runtime_binding_ok, bool):
                raise ApiError("VALIDATION_ERROR", "runtime_bindings ok must be a boolean")
            references_count = runtime_bindings.get("references_count")
            if (
                isinstance(references_count, bool)
                or not isinstance(references_count, int)
                or references_count < 0
            ):
                raise ApiError(
                    "VALIDATION_ERROR",
                    "runtime_bindings references_count must be a non-negative integer",
                )
            classification_counts = runtime_bindings.get("classification_counts")
            if not isinstance(classification_counts, dict) or not all(
                isinstance(key, str)
                and isinstance(value, int)
                and not isinstance(value, bool)
                and value >= 0
                for key, value in classification_counts.items()
            ):
                raise ApiError(
                    "VALIDATION_ERROR",
                    "runtime_bindings classification_counts must map strings to non-negative integers",
                )
            uncovered_references = runtime_bindings.get("uncovered_references")
            if not isinstance(uncovered_references, list) or not all(
                isinstance(item, dict) for item in uncovered_references
            ):
                raise ApiError(
                    "VALIDATION_ERROR",
                    "runtime_bindings uncovered_references must be a list of objects",
                )
            references = runtime_bindings.get("references", [])
            if not isinstance(references, list) or not all(
                isinstance(item, dict) for item in references
            ):
                raise ApiError(
                    "VALIDATION_ERROR",
                    "runtime_bindings references must be a list of objects",
                )
            for optional_text_key in ("generated_at", "inventory", "source_inventory"):
                value = runtime_bindings.get(optional_text_key)
                if value is not None and not isinstance(value, str):
                    raise ApiError(
                        "VALIDATION_ERROR",
                        f"runtime_bindings {optional_text_key} must be a string or null",
                    )
            runtime_selected = {
                "schema_version": 1,
                "generated_at": runtime_bindings.get("generated_at"),
                "inventory": runtime_bindings.get("inventory")
                or runtime_bindings.get("source_inventory"),
                "references_count": references_count,
                "classification_counts": classification_counts,
                "uncovered_references": uncovered_references,
                "references": references,
                "ok": runtime_binding_ok,
            }
            if runtime_ok is None:
                runtime_ok = runtime_binding_ok
            elif runtime_ok != runtime_binding_ok:
                raise ApiError(
                    "VALIDATION_ERROR",
                    "runtime_ok does not match runtime_bindings ok",
                )
        generated_at = payload.get("generated_at")
        if generated_at is not None and not isinstance(generated_at, str):
            raise ApiError("VALIDATION_ERROR", "inventory generated_at must be a string")
        secret_ok = payload.get("secret_ok")
        if secret_ok is not None and not isinstance(secret_ok, bool):
            raise ApiError("VALIDATION_ERROR", "secret_ok must be a boolean or null")
        secret_scan = payload.get("secret_scan")
        secret_selected: dict[str, Any] | None = None
        if secret_scan is not None:
            if not isinstance(secret_scan, dict):
                raise ApiError(
                    "VALIDATION_ERROR", "secret_scan must be an object or null"
                )
            unknown_secret = set(secret_scan) - SECRET_SCAN_KEYS
            if unknown_secret:
                raise ApiError(
                    "VALIDATION_ERROR",
                    "secret_scan contains unknown fields",
                    details={"unknown": sorted(unknown_secret)},
                )
            if secret_scan.get("schema_version") != 1:
                raise ApiError(
                    "VALIDATION_ERROR", "secret_scan schema_version must be 1"
                )
            secret_scan_ok = secret_scan.get("ok")
            if not isinstance(secret_scan_ok, bool):
                raise ApiError("VALIDATION_ERROR", "secret_scan ok must be a boolean")
            scanned_files = secret_scan.get("scanned_files")
            findings_count = secret_scan.get("findings_count")
            for field_name, value in (
                ("scanned_files", scanned_files),
                ("findings_count", findings_count),
            ):
                if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                    raise ApiError(
                        "VALIDATION_ERROR",
                        f"secret_scan {field_name} must be a non-negative integer",
                    )
            findings = secret_scan.get("findings")
            if not isinstance(findings, list):
                raise ApiError("VALIDATION_ERROR", "secret_scan findings must be a list")
            for finding in findings:
                if not isinstance(finding, dict):
                    raise ApiError(
                        "VALIDATION_ERROR",
                        "secret_scan findings entries must be objects",
                    )
                unknown_finding = set(finding) - SECRET_FINDING_KEYS
                if unknown_finding:
                    raise ApiError(
                        "VALIDATION_ERROR",
                        "secret_scan finding contains unknown fields",
                        details={"unknown": sorted(unknown_finding)},
                    )
                if set(finding) != SECRET_FINDING_KEYS:
                    raise ApiError(
                        "VALIDATION_ERROR",
                        "secret_scan finding fields must be exactly path, line, kind, key, severity, fingerprint",
                    )
                if not isinstance(finding.get("path"), str) or not finding["path"]:
                    raise ApiError("VALIDATION_ERROR", "secret_scan finding path is invalid")
                line = finding.get("line")
                if isinstance(line, bool) or not isinstance(line, int) or line < 1:
                    raise ApiError("VALIDATION_ERROR", "secret_scan finding line is invalid")
                for text_key in ("kind", "key", "severity", "fingerprint"):
                    if not isinstance(finding.get(text_key), str) or not finding[text_key]:
                        raise ApiError(
                            "VALIDATION_ERROR",
                            f"secret_scan finding {text_key} is invalid",
                        )
            unreadable_secret = secret_scan.get("unreadable")
            if not isinstance(unreadable_secret, list):
                raise ApiError(
                    "VALIDATION_ERROR", "secret_scan unreadable must be a list"
                )
            for item in unreadable_secret:
                if not isinstance(item, dict) or set(item) - SECRET_UNREADABLE_KEYS:
                    raise ApiError(
                        "VALIDATION_ERROR",
                        "secret_scan unreadable entries contain unknown fields",
                    )
                if not isinstance(item.get("path"), str) or not item["path"]:
                    raise ApiError(
                        "VALIDATION_ERROR", "secret_scan unreadable path is invalid"
                    )
            for counts_key in ("counts_by_severity", "counts_by_kind"):
                counts = secret_scan.get(counts_key)
                if not isinstance(counts, dict) or not all(
                    isinstance(key, str)
                    and isinstance(value, int)
                    and not isinstance(value, bool)
                    and value >= 0
                    for key, value in counts.items()
                ):
                    raise ApiError(
                        "VALIDATION_ERROR",
                        f"secret_scan {counts_key} must map strings to non-negative integers",
                    )
            secret_scan_generated = secret_scan.get("generated_at")
            if secret_scan_generated is not None and not isinstance(secret_scan_generated, str):
                raise ApiError(
                    "VALIDATION_ERROR",
                    "secret_scan generated_at must be a string or null",
                )
            secret_selected = {
                "schema_version": 1,
                "generated_at": secret_scan_generated,
                "scanned_files": scanned_files,
                "findings_count": findings_count,
                "findings": findings,
                "unreadable": unreadable_secret,
                "counts_by_severity": secret_scan.get("counts_by_severity"),
                "counts_by_kind": secret_scan.get("counts_by_kind"),
                "ok": secret_scan_ok,
            }
            if secret_ok is None:
                secret_ok = secret_scan_ok
            elif secret_ok != secret_scan_ok:
                raise ApiError(
                    "VALIDATION_ERROR", "secret_ok does not match secret_scan ok"
                )
        selected: dict[str, Any] = {
            "schema_version": 1,
            "machine_id": machine_id,
            "generated_at": generated_at,
            "manifest": payload.get("manifest"),
            "policy": payload.get("policy"),
            "policy_rule_count": policy_rule_count,
            "roots": roots,
            "counts": clean_counts,
            "policy_categories": policy_categories,
            "unreadable_policy_categories": unreadable_policy_categories,
            "manifest_scripts": payload.get("manifest_scripts", []),
            "duplicate_groups": duplicate_groups,
            "action_catalog": action_catalog_selected,
            "action_catalog_error": action_catalog_error,
            "scripts": payload.get("scripts", []),
            "unreadable": payload.get("unreadable", []),
            "ok": ok,
            "inventory_ok": inventory_ok,
            "runtime_ok": runtime_ok,
            "runtime_bindings": runtime_selected,
            "secret_ok": secret_ok,
            "secret_scan": secret_selected,
        }
        for catalog_key in (
            "services",
            "service_catalog",
            "listening_ports",
            "ports",
            "containers",
            "docker_containers",
            "certificates",
            "tls_certificates",
            "firewall_rules",
            "network_firewall_rules",
            "dependencies",
            "service_dependencies",
        ):
            entries = payload.get(catalog_key)
            if entries is None:
                continue
            if not isinstance(entries, list) or not all(
                isinstance(item, (str, dict)) for item in entries
            ):
                raise ApiError(
                    "VALIDATION_ERROR",
                    f"inventory {catalog_key} must be a list of strings or objects",
                )
            selected[catalog_key] = redact_data(
                entries[:256], max_string=512, max_items=256
            )
        return selected

    def record_inventory(
        self,
        machine_id: str,
        payload: Any,
        *,
        actor: str,
        actor_role: str,
        request_id: str | None = None,
        max_bytes: int = 1_048_576,
    ) -> dict[str, Any]:
        machine = self._get_machine(machine_id)
        report = self._validate_inventory_payload(
            payload, machine_id=machine.machine_id, max_bytes=max_bytes
        )
        now = utcnow()
        inventory = self._inventory_for(machine.machine_id)
        previous_report = (
            inventory.report
            if inventory is not None and isinstance(inventory.report, dict)
            else None
        )
        inventory_changes = compute_inventory_diff(previous_report, report)
        if inventory is None:
            inventory = MachineInventory(
                machine_id=machine.machine_id,
                received_at=now,
                uploaded_at=now,
                uploaded_by=actor,
            )
            self.session.add(inventory)
        inventory.schema_version = 1
        inventory.generated_at = report.get("generated_at")
        inventory.ok = bool(report["ok"])
        inventory.counts = report["counts"]
        inventory.policy_categories = report["policy_categories"]
        inventory.policy = report.get("policy")
        inventory.policy_rule_count = int(report["policy_rule_count"])
        inventory.report = report
        inventory.uploaded_by = actor
        inventory.uploaded_at = now
        inventory.received_at = now
        machine.last_seen_at = now
        report_sha256 = hashlib.sha256(
            json.dumps(
                report,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
        snapshot = MachineInventorySnapshot(
            machine_id=machine.machine_id,
            generated_at=report.get("generated_at"),
            ok=bool(report["ok"]),
            counts=report["counts"],
            policy_categories=report["policy_categories"],
            uploaded_by=actor,
            received_at=now,
            report=report,
            report_sha256=report_sha256,
        )
        self.session.add(snapshot)
        self.session.flush()
        event = record_platform_event(
            self.session,
            actor=actor,
            actor_role=actor_role,
            action="machine_inventory_reported",
            resource_type="machine",
            resource_id=machine.machine_id,
            details={
                "ok": bool(report["ok"]),
                "inventory_ok": report.get("inventory_ok", bool(report["ok"])),
                "counts": report["counts"],
                "policy_categories": report["policy_categories"],
                "unreadable_policy_categories": report.get(
                    "unreadable_policy_categories", {}
                ),
                "unreadable_count": len(report.get("unreadable", [])),
                "runtime_ok": report.get("runtime_ok"),
                "runtime_uncovered_count": (
                    len(report.get("runtime_bindings", {}).get("uncovered_references", []))
                    if isinstance(report.get("runtime_bindings"), dict)
                    else None
                ),
                "masked_scan_ok": report.get("secret_ok"),
                "masked_findings_count": (
                    report.get("secret_scan", {}).get("findings_count")
                    if isinstance(report.get("secret_scan"), dict)
                    else None
                ),
                "masked_unreadable_count": (
                    len(report.get("secret_scan", {}).get("unreadable", []))
                    if isinstance(report.get("secret_scan"), dict)
                    else None
                ),
                "action_catalog_count": len(report.get("action_catalog", [])),
                "duplicate_groups": report["counts"].get("duplicate_groups"),
                "unreviewed_duplicate_groups": report["counts"].get(
                    "unreviewed_duplicate_groups"
                ),
                "inventory_changes": inventory_changes["summary"],
                "snapshot_id": snapshot.id,
                "generated_at": report.get("generated_at"),
            },
            request_id=request_id,
        )
        existing_snapshots = self.session.scalars(
            select(MachineInventorySnapshot)
            .where(MachineInventorySnapshot.machine_id == machine.machine_id)
            .order_by(
                MachineInventorySnapshot.received_at.desc(),
                MachineInventorySnapshot.id.desc(),
            )
        ).all()
        for extra in existing_snapshots[SNAPSHOT_RETENTION:]:
            self.session.delete(extra)
        self.session.commit()
        machine_dict = self.machine_to_dict(machine, inventory)
        return {
            **machine_dict,
            "machine": machine_dict,
            "inventory": report,
            "inventory_summary": self._inventory_summary(inventory),
            "snapshot_id": snapshot.id,
            "inventory_changes": inventory_changes,
            "audit_event_id": event.id,
            "idempotent": False,
        }

    def get_inventory(self, machine_id: str) -> dict[str, Any]:
        machine = self._get_machine(machine_id)
        inventory = self._inventory_for(machine.machine_id)
        if inventory is None:
            raise ApiError("NOT_FOUND", f"Inventory not found for machine: {machine_id}")
        return {
            "machine_id": machine.machine_id,
            "inventory": inventory.report,
            "summary": self._inventory_summary(inventory),
            "machine": self.machine_to_dict(machine, inventory),
        }

    def list_inventory_history(
        self,
        machine_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        machine = self._get_machine(machine_id)
        result = list_platform_events(
            self.session,
            action="machine_inventory_reported",
            resource_type="machine",
            resource_id=machine.machine_id,
            limit=limit,
            offset=offset,
        )
        return {"machine_id": machine.machine_id, **result}

    @staticmethod
    def _snapshot_summary(snapshot: MachineInventorySnapshot) -> dict[str, Any]:
        return {
            "snapshot_id": snapshot.id,
            "machine_id": snapshot.machine_id,
            "generated_at": snapshot.generated_at,
            "ok": bool(snapshot.ok),
            "counts": snapshot.counts,
            "policy_categories": snapshot.policy_categories,
            "uploaded_by": snapshot.uploaded_by,
            "received_at": isoformat_z(snapshot.received_at),
            "report_sha256": snapshot.report_sha256,
        }

    def list_inventory_snapshots(
        self,
        machine_id: str,
        *,
        limit: int = 20,
        offset: int = 0,
    ) -> dict[str, Any]:
        machine = self._get_machine(machine_id)
        limit = max(1, min(int(limit), 100))
        offset = max(0, int(offset))
        condition = MachineInventorySnapshot.machine_id == machine.machine_id
        total = int(
            self.session.scalar(
                select(func.count())
                .select_from(MachineInventorySnapshot)
                .where(condition)
            )
            or 0
        )
        rows = self.session.scalars(
            select(MachineInventorySnapshot)
            .where(condition)
            .order_by(
                MachineInventorySnapshot.received_at.desc(),
                MachineInventorySnapshot.id.desc(),
            )
            .offset(offset)
            .limit(limit)
        ).all()
        items = [self._snapshot_summary(row) for row in rows]
        return {
            "machine_id": machine.machine_id,
            "items": items,
            "snapshots": items,
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    def get_inventory_snapshot(
        self, machine_id: str, snapshot_id: int
    ) -> dict[str, Any]:
        machine = self._get_machine(machine_id)
        snapshot = self.session.scalar(
            select(MachineInventorySnapshot).where(
                MachineInventorySnapshot.machine_id == machine.machine_id,
                MachineInventorySnapshot.id == snapshot_id,
            )
        )
        if snapshot is None:
            raise ApiError(
                "NOT_FOUND",
                f"Inventory snapshot not found: {machine_id}/{snapshot_id}",
            )
        return {
            "machine_id": machine.machine_id,
            "snapshot": self._snapshot_summary(snapshot),
            "inventory": snapshot.report,
        }

    def get_inventory_diff(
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
            index = next(
                idx for idx, row in enumerate(rows) if row.id == target.id
            )
            previous = rows[index + 1] if index + 1 < len(rows) else None
        if previous is None:
            return {
                "machine_id": machine.machine_id,
                "available": False,
                "from_snapshot_id": None,
                "to_snapshot_id": target.id,
                "from_snapshot": None,
                "to_snapshot": self._snapshot_summary(target),
                "changes": None,
            }
        changes = compute_inventory_diff(previous.report or {}, target.report or {})
        return {
            "machine_id": machine.machine_id,
            "available": True,
            "from_snapshot_id": previous.id,
            "to_snapshot_id": target.id,
            "from_snapshot": self._snapshot_summary(previous),
            "to_snapshot": self._snapshot_summary(target),
            "changes": changes,
        }

    @staticmethod
    def _inventory_summary_sections(
        report: dict[str, Any],
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        runtime = report.get("runtime_bindings")
        runtime_summary: dict[str, Any] | None = None
        if isinstance(runtime, dict):
            runtime_summary = {
                key: value
                for key, value in runtime.items()
                if key not in {"uncovered_references", "references"}
            }
        scan = report.get("secret_scan")
        secret_summary: dict[str, Any] | None = None
        if isinstance(scan, dict):
            secret_summary = {
                key: value
                for key, value in scan.items()
                if key not in {"findings", "unreadable"}
            }
            unreadable = scan.get("unreadable")
            secret_summary["unreadable_count"] = (
                len(unreadable) if isinstance(unreadable, list) else 0
            )
        return runtime_summary, secret_summary

    def list_inventory_collection(
        self,
        machine_id: str,
        *,
        kind: str,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        collections = {
            "runtime-findings": ("runtime_bindings", "uncovered_references"),
            "secret-findings": ("secret_scan", "findings"),
            "secret-unreadable": ("secret_scan", "unreadable"),
            "unreadable": (None, "unreadable"),
            "duplicate-groups": (None, "duplicate_groups"),
        }
        if kind not in collections:
            raise ApiError("NOT_FOUND", f"Inventory collection not found: {kind}")
        machine = self._get_machine(machine_id)
        inventory = self._inventory_for(machine.machine_id)
        if inventory is None:
            raise ApiError("NOT_FOUND", f"Inventory not found for machine: {machine_id}")
        report = inventory.report if isinstance(inventory.report, dict) else {}
        parent_key, item_key = collections[kind]
        container: Any = report.get(parent_key) if parent_key else report
        raw_rows = container.get(item_key) if isinstance(container, dict) else None
        rows = raw_rows if isinstance(raw_rows, list) else []
        total = len(rows)
        limit = max(1, min(int(limit), 500))
        offset = max(0, int(offset))
        page = rows[offset : offset + limit]
        runtime_summary, secret_summary = self._inventory_summary_sections(report)
        return {
            "machine_id": machine.machine_id,
            "kind": kind,
            "generated_at": report.get("generated_at") or inventory.generated_at,
            "received_at": isoformat_z(inventory.received_at),
            "uploaded_by": inventory.uploaded_by,
            "ok": bool(inventory.ok),
            "inventory_ok": report.get("inventory_ok", bool(inventory.ok)),
            "runtime_ok": report.get("runtime_ok"),
            "secret_ok": report.get("secret_ok"),
            "counts": inventory.counts,
            "runtime_bindings": runtime_summary,
            "secret_scan": secret_summary,
            "unreadable_policy_categories": report.get(
                "unreadable_policy_categories", {}
            ),
            "total": total,
            "limit": limit,
            "offset": offset,
            "items": page,
        }

    def list_machine_scripts(
        self,
        machine_id: str,
        *,
        status: str | None = None,
        policy_category: str | None = None,
        q: str | None = None,
        limit: int = 200,
        offset: int = 0,
        include_details: bool = True,
    ) -> dict[str, Any]:
        machine = self._get_machine(machine_id)
        inventory = self._inventory_for(machine.machine_id)
        if inventory is None:
            raise ApiError("NOT_FOUND", f"Inventory not found for machine: {machine_id}")
        report = inventory.report if isinstance(inventory.report, dict) else {}
        scripts = report.get("scripts")
        rows = scripts if isinstance(scripts, list) else []
        status_norm = status.strip().lower() if status else None
        category_norm = policy_category.strip() if policy_category else None
        query_norm = q.strip().lower() if q else None
        filtered: list[dict[str, Any]] = []
        for item in rows:
            if not isinstance(item, dict):
                continue
            if status_norm and str(item.get("status") or "").lower() != status_norm:
                continue
            if category_norm and item.get("policy_category") != category_norm:
                continue
            if query_norm and query_norm not in str(item.get("path") or "").lower():
                continue
            filtered.append(item)
        total = len(filtered)
        limit = max(1, min(int(limit), 500))
        offset = max(0, int(offset))
        page = filtered[offset : offset + limit]
        runtime = report.get("runtime_bindings")
        secret_scan = (
            report.get("secret_scan")
            if isinstance(report.get("secret_scan"), dict)
            else None
        )
        manifest_scripts = report.get("manifest_scripts", [])
        unreadable = report.get("unreadable", [])
        duplicate_groups = report.get("duplicate_groups", [])
        if not include_details:
            if isinstance(runtime, dict):
                runtime = {
                    **runtime,
                    "uncovered_references": [],
                    "references": [],
                }
            if isinstance(secret_scan, dict):
                secret_scan = {
                    **secret_scan,
                    "findings": [],
                    "unreadable": [],
                }
            manifest_scripts = []
            unreadable = []
            duplicate_groups = []
        return {
            "machine_id": machine.machine_id,
            "generated_at": report.get("generated_at") or inventory.generated_at,
            "received_at": isoformat_z(inventory.received_at),
            "uploaded_by": inventory.uploaded_by,
            "ok": bool(inventory.ok),
            "inventory_ok": report.get("inventory_ok", bool(inventory.ok)),
            "runtime_ok": report.get("runtime_ok"),
            "counts": inventory.counts,
            "policy_categories": inventory.policy_categories,
            "policy": inventory.policy,
            "policy_rule_count": inventory.policy_rule_count,
            "filters": {
                "status": status,
                "policy_category": policy_category,
                "q": q,
            },
            "total": total,
            "limit": limit,
            "offset": offset,
            "items": page,
            "scripts": page,
            "manifest_scripts": manifest_scripts,
            "runtime_bindings": runtime if isinstance(runtime, dict) else None,
            "secret_ok": report.get("secret_ok"),
            "secret_scan": secret_scan,
            "unreadable": unreadable,
            "unreadable_policy_categories": report.get(
                "unreadable_policy_categories", {}
            ),
            "duplicate_groups": duplicate_groups,
        }

    def list_machine_actions(
        self,
        machine_id: str,
        settings: Settings,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))

        def _paged_actions(actions: list[dict[str, Any]], **extra: Any) -> dict[str, Any]:
            total = len(actions)
            page = actions[offset : offset + limit]
            return {
                "machine_id": machine.machine_id,
                "transport": machine.transport,
                "enabled": bool(machine.enabled),
                "total": total,
                "limit": limit,
                "offset": offset,
                "items": page,
                "actions": page,
                **extra,
            }

        machine = self._get_machine(machine_id)
        inventory = self._inventory_for(machine.machine_id)
        inventory_report = (
            inventory.report
            if inventory is not None and isinstance(inventory.report, dict)
            else {}
        )
        uploaded_catalog = inventory_report.get("action_catalog")
        if isinstance(uploaded_catalog, list) and uploaded_catalog:
            actions = []
            for item in uploaded_catalog:
                if not isinstance(item, dict):
                    continue
                metadata = dict(item)
                metadata.setdefault("machine_id", machine.machine_id)
                actions.append(metadata)
            return _paged_actions(
                actions,
                manifest=inventory_report.get("manifest"),
                catalog_source="inventory_report",
            )
        manifest_text = machine.manifest_path
        if not manifest_text and settings.machine_registry:
            try:
                registry_config = load_machine_registry(settings.machine_registry)
            except MachineConfigError as exc:
                raise ApiError(
                    "MACHINE_MANIFEST_UNAVAILABLE",
                    "Machine registry configuration is unavailable",
                ) from exc
            definition = registry_config.get(machine.machine_id)
            if definition is not None and definition.manifest_path is not None:
                manifest_text = str(definition.manifest_path)
        if not manifest_text:
            raise ApiError(
                "MACHINE_MANIFEST_UNAVAILABLE",
                f"Machine has no script manifest registered: {machine_id}",
            )
        manifest_path = Path(manifest_text).expanduser()
        from aiops.infrastructure.execution.action_wrapper.registry import build_default_registry
        from aiops.infrastructure.execution.action_wrapper.script_manifest import ScriptManifestError, load_script_manifest

        try:
            manifest_entries = load_script_manifest(manifest_path)
            machine_settings = replace(
                settings,
                script_manifest=str(manifest_path),
            )
            action_registry = build_default_registry(machine_settings)
        except (ScriptManifestError, OSError, ValueError) as exc:
            raise ApiError(
                "MACHINE_MANIFEST_UNAVAILABLE",
                f"Machine script manifest is unavailable ({type(exc).__name__})",
            ) from exc
        actions: list[dict[str, Any]] = []
        for action_name in sorted(manifest_entries):
            definition = action_registry.get(action_name)
            if definition is None:
                continue
            metadata = definition.metadata()
            metadata["machine_id"] = machine.machine_id
            metadata["manifest_reference"] = manifest_entries[action_name].reference
            actions.append(metadata)
        return _paged_actions(
            actions,
            manifest=str(manifest_path.resolve()),
            catalog_source="local_manifest",
        )

    @staticmethod
    def resource_snapshot_to_dict(row: MachineResourceSnapshot) -> dict[str, Any]:
        metrics = row.metrics if isinstance(row.metrics, dict) else {}
        disk_metrics = metrics.get("disk") if isinstance(metrics.get("disk"), dict) else {}
        gpu_metrics = metrics.get("gpu") if isinstance(metrics.get("gpu"), dict) else {}
        network_metrics = (
            metrics.get("network") if isinstance(metrics.get("network"), dict) else {}
        )
        return {
            "snapshot_id": row.id,
            "machine_id": row.machine_id,
            "collected_at": isoformat_z(row.collected_at),
            "received_at": isoformat_z(row.received_at),
            "source": row.source,
            "collected_by": row.collected_by,
            "hostname": row.hostname,
            "os": row.os,
            "kernel": row.kernel,
            "cpu": {
                "usage_percent": row.cpu_usage_percent,
                "cores": row.cpu_cores,
                "load_1": row.cpu_load_1,
                "load_5": row.cpu_load_5,
                "load_15": row.cpu_load_15,
            },
            "memory": {
                "total_bytes": row.memory_total_bytes,
                "used_bytes": row.memory_used_bytes,
                "usage_percent": row.memory_usage_percent,
                "swap_total_bytes": row.swap_total_bytes,
                "swap_used_bytes": row.swap_used_bytes,
            },
            "disk": {
                "mount_point": disk_metrics.get("mount_point") or "/",
                "total_bytes": row.disk_total_bytes,
                "used_bytes": row.disk_used_bytes,
                "usage_percent": row.disk_usage_percent,
            },
            "gpu": {
                "available": bool(gpu_metrics.get("available")),
                "count": int(row.gpu_count or 0),
                "avg_utilization_percent": row.gpu_avg_utilization_percent,
                "avg_memory_usage_percent": row.gpu_avg_memory_usage_percent,
                "devices": gpu_metrics.get("devices")
                if isinstance(gpu_metrics.get("devices"), list)
                else [],
            },
            "network": {
                "rx_bytes_total": row.network_rx_bytes,
                "tx_bytes_total": row.network_tx_bytes,
                "interfaces": network_metrics.get("interfaces")
                if isinstance(network_metrics.get("interfaces"), list)
                else [],
            },
            "uptime_seconds": row.uptime_seconds,
            "cpu_usage_percent": row.cpu_usage_percent,
            "memory_usage_percent": row.memory_usage_percent,
            "disk_usage_percent": row.disk_usage_percent,
        }

    @staticmethod
    def resource_network_rate(
        latest: MachineResourceSnapshot | None,
        previous: MachineResourceSnapshot | None,
    ) -> dict[str, float | None]:
        result: dict[str, float | None] = {
            "rx_bytes_per_sec": None,
            "tx_bytes_per_sec": None,
        }
        if latest is None or previous is None:
            return result
        elapsed = (
            as_utc(latest.collected_at) - as_utc(previous.collected_at)
        ).total_seconds()
        if elapsed <= 0:
            return result
        for key, current, prior in (
            ("rx_bytes_per_sec", latest.network_rx_bytes, previous.network_rx_bytes),
            ("tx_bytes_per_sec", latest.network_tx_bytes, previous.network_tx_bytes),
        ):
            if current is None or prior is None:
                continue
            delta = int(current) - int(prior)
            if delta >= 0:
                result[key] = round(delta / elapsed, 2)
        return result

    def _latest_resource_pair(
        self, machine_id: str
    ) -> tuple[MachineResourceSnapshot | None, MachineResourceSnapshot | None]:
        rows = self.session.scalars(
            select(MachineResourceSnapshot)
            .where(MachineResourceSnapshot.machine_id == machine_id)
            .order_by(
                MachineResourceSnapshot.collected_at.desc(),
                MachineResourceSnapshot.id.desc(),
            )
            .limit(2)
        ).all()
        latest = rows[0] if rows else None
        previous = rows[1] if len(rows) > 1 else None
        return latest, previous

    def latest_resource_map(
        self,
        machine_ids: list[str] | None = None,
        *,
        stale_seconds: int = 300,
        now: datetime | None = None,
    ) -> dict[str, dict[str, Any]]:
        current = as_utc(now or utcnow())
        if machine_ids is None:
            machine_ids = [
                machine.machine_id
                for machine in self.session.scalars(
                    select(Machine).order_by(Machine.machine_id.asc())
                ).all()
            ]
        result: dict[str, dict[str, Any]] = {}
        for machine_id in machine_ids:
            latest, previous = self._latest_resource_pair(machine_id)
            if latest is None:
                continue
            age_seconds = max(
                0.0, (current - as_utc(latest.collected_at)).total_seconds()
            )
            summary = self.resource_snapshot_to_dict(latest)
            rate = self.resource_network_rate(latest, previous)
            result[machine_id] = {
                **summary,
                "stale": age_seconds > max(1, int(stale_seconds)),
                "age_seconds": round(age_seconds, 2),
                "network_rate": rate,
            }
        return result

    def record_resources(
        self,
        machine_id: str,
        payload: ResourceSnapshotCreate,
        *,
        actor: str,
        actor_role: str,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        machine = self._get_machine(machine_id)
        now = utcnow()
        metrics = json.loads(payload.model_dump_json())
        devices = payload.gpu.devices
        gpu_avg_util = (
            round(
                sum(float(item.utilization_percent) for item in devices if item.utilization_percent is not None)
                / len([item for item in devices if item.utilization_percent is not None]),
                2,
            )
            if any(item.utilization_percent is not None for item in devices)
            else None
        )
        memory_usage_ratios = [
            float(item.memory_used_mb) / float(item.memory_total_mb) * 100.0
            for item in devices
            if item.memory_total_mb
            and float(item.memory_total_mb) > 0
            and item.memory_used_mb is not None
        ]
        gpu_avg_mem = (
            round(sum(memory_usage_ratios) / len(memory_usage_ratios), 2)
            if memory_usage_ratios
            else None
        )
        fields: dict[str, Any] = {
            "machine_id": machine.machine_id,
            "collected_at": as_utc(payload.collected_at),
            "received_at": now,
            "source": payload.source,
            "collected_by": actor[:128],
            "hostname": payload.hostname,
            "os": payload.os,
            "kernel": payload.kernel,
            "cpu_usage_percent": payload.cpu.usage_percent,
            "cpu_cores": payload.cpu.cores,
            "cpu_load_1": payload.cpu.load_1,
            "cpu_load_5": payload.cpu.load_5,
            "cpu_load_15": payload.cpu.load_15,
            "memory_total_bytes": payload.memory.total_bytes,
            "memory_used_bytes": payload.memory.used_bytes,
            "memory_usage_percent": payload.memory.usage_percent,
            "swap_total_bytes": payload.memory.swap_total_bytes,
            "swap_used_bytes": payload.memory.swap_used_bytes,
            "disk_total_bytes": payload.disk.total_bytes,
            "disk_used_bytes": payload.disk.used_bytes,
            "disk_usage_percent": payload.disk.usage_percent,
            "gpu_count": payload.gpu.count,
            "gpu_avg_utilization_percent": gpu_avg_util,
            "gpu_avg_memory_usage_percent": gpu_avg_mem,
            "network_rx_bytes": payload.network.rx_bytes_total,
            "network_tx_bytes": payload.network.tx_bytes_total,
            "uptime_seconds": payload.uptime_seconds,
            "metrics": metrics,
        }
        existing = self.session.scalar(
            select(MachineResourceSnapshot).where(
                MachineResourceSnapshot.machine_id == machine.machine_id,
                MachineResourceSnapshot.collected_at == fields["collected_at"],
            )
        )
        audit_event = None
        idempotent = existing is not None
        if existing is not None:
            for key, value in fields.items():
                setattr(existing, key, value)
            row = existing
        else:
            row = MachineResourceSnapshot(**fields, created_at=now)
            self.session.add(row)
            self.session.flush()
            audit_event = record_platform_event(
                self.session,
                actor=actor,
                actor_role=actor_role,
                action="machine_resources_reported",
                resource_type="machine",
                resource_id=machine.machine_id,
                details={
                    "collected_at": isoformat_z(fields["collected_at"]),
                    "source": row.source,
                    "cpu_usage_percent": row.cpu_usage_percent,
                    "memory_usage_percent": row.memory_usage_percent,
                    "disk_usage_percent": row.disk_usage_percent,
                    "gpu_count": row.gpu_count,
                    "gpu_avg_utilization_percent": row.gpu_avg_utilization_percent,
                    "snapshot_id": row.id,
                },
                request_id=request_id,
            )
        machine.last_seen_at = now
        extra_ids = [
            item
            for item in self.session.scalars(
                select(MachineResourceSnapshot.id)
                .where(MachineResourceSnapshot.machine_id == machine.machine_id)
                .order_by(
                    MachineResourceSnapshot.collected_at.desc(),
                    MachineResourceSnapshot.id.desc(),
                )
                .offset(RESOURCE_SNAPSHOT_RETENTION)
            ).all()
        ]
        for extra_id in extra_ids:
            extra = self.session.get(MachineResourceSnapshot, extra_id)
            if extra is not None:
                self.session.delete(extra)
        self.session.commit()
        latest, previous = self._latest_resource_pair(machine.machine_id)
        result = self.resource_snapshot_to_dict(row)
        return {
            **result,
            "snapshot": result,
            "network_rate": self.resource_network_rate(latest, previous),
            "idempotent": idempotent,
            "audit_event_id": audit_event.id if audit_event is not None else None,
        }

    def get_resources(
        self,
        machine_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        machine = self._get_machine(machine_id)
        condition = MachineResourceSnapshot.machine_id == machine.machine_id
        total = int(
            self.session.scalar(
                select(func.count())
                .select_from(MachineResourceSnapshot)
                .where(condition)
            )
            or 0
        )
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        rows = self.session.scalars(
            select(MachineResourceSnapshot)
            .where(condition)
            .order_by(
                MachineResourceSnapshot.collected_at.desc(),
                MachineResourceSnapshot.id.desc(),
            )
            .offset(offset)
            .limit(limit)
        ).all()
        latest, previous = self._latest_resource_pair(machine.machine_id)
        items = [self.resource_snapshot_to_dict(row) for row in rows]
        latest_dict = (
            {**self.resource_snapshot_to_dict(latest), "network_rate": self.resource_network_rate(latest, previous)}
            if latest is not None
            else None
        )
        return {
            "machine_id": machine.machine_id,
            "available": latest is not None,
            "latest": latest_dict,
            "network_rate": self.resource_network_rate(latest, previous),
            "items": items,
            "snapshots": items,
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    def sync_registry(self, registry: MachineRegistry) -> dict[str, Any]:
        created: list[str] = []
        updated: list[str] = []
        unchanged: list[str] = []
        now = utcnow()
        for definition in registry.machines:
            machine = self.session.scalar(
                select(Machine).where(Machine.machine_id == definition.machine_id)
            )
            desired = {
                "name": definition.name,
                "address": definition.address,
                "transport": definition.transport,
                "environment": definition.environment,
                "tags": list(definition.tags),
                "aliases": list(definition.aliases),
                "enabled": definition.enabled,
                "description": definition.description,
                "ssh_user": definition.ssh_user,
                "ssh_port": definition.ssh_port,
                "ssh_key_env": definition.ssh_key_env,
                "manifest_path": str(definition.manifest_path) if definition.manifest_path else None,
            }
            if machine is None:
                machine = Machine(
                    machine_id=definition.machine_id,
                    registered_via="registry",
                    created_at=now,
                    updated_at=now,
                    last_seen_at=None,
                    **desired,
                )
                self._check_identifier_conflicts(machine)
                self.session.add(machine)
                self.session.flush()
                created.append(machine.machine_id)
                record_platform_event(
                    self.session,
                    actor="registry",
                    actor_role="system",
                    action="machine_synced",
                    resource_type="machine",
                    resource_id=machine.machine_id,
                    details={"created": True, "transport": machine.transport, "address": machine.address},
                )
                continue
            changed: dict[str, Any] = {}
            for field_name, value in desired.items():
                current = getattr(machine, field_name)
                if field_name in {"tags", "aliases"}:
                    current = list(current or [])
                if current != value:
                    changed[field_name] = {"from": current, "to": value}
                    setattr(machine, field_name, value)
            if changed:
                self._check_identifier_conflicts(machine)
                machine.registered_via = "registry"
                machine.updated_at = now
                updated.append(machine.machine_id)
                record_platform_event(
                    self.session,
                    actor="registry",
                    actor_role="system",
                    action="machine_synced",
                    resource_type="machine",
                    resource_id=machine.machine_id,
                    details={"created": False, "changes": changed},
                )
            else:
                unchanged.append(machine.machine_id)
        self.session.commit()
        return {
            "ok": True,
            "created": created,
            "updated": updated,
            "unchanged": unchanged,
            "total": len(registry.machines),
        }
