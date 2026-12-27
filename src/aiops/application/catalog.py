"""Lightweight asset/service catalog and catalog drift over inventory snapshots."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from aiops.domain.errors import ApiError
from aiops.application.machines import MachineService, machine_status
from aiops.infrastructure.persistence.models import Machine, MachineInventory, MachineInventorySnapshot
from aiops.infrastructure.security import isoformat_z, redact_data

CATALOG_SECTIONS = (
    "services",
    "listening_ports",
    "containers",
    "certificates",
    "dependencies",
    "firewall_rules",
)


def _list_field(report: dict[str, Any], *names: str) -> list[Any]:
    for name in names:
        value = report.get(name)
        if isinstance(value, list):
            return [redact_data(item) for item in value[:256]]
    return []


def extract_catalog(report: dict[str, Any] | None) -> dict[str, list[Any]]:
    source = report if isinstance(report, dict) else {}
    return {
        "services": _list_field(source, "services", "service_catalog"),
        "listening_ports": _list_field(source, "listening_ports", "ports"),
        "containers": _list_field(source, "containers", "docker_containers"),
        "certificates": _list_field(source, "certificates", "tls_certificates"),
        "dependencies": _list_field(source, "dependencies", "service_dependencies"),
        "firewall_rules": _list_field(
            source, "firewall_rules", "network_firewall_rules"
        ),
    }


def _canonical_item(item: Any) -> str:
    if isinstance(item, dict):
        key = item.get("name") or item.get("service") or item.get("port") or item.get("id")
        if key is not None:
            return f"{key}:{item.get('version', '')}:{item.get('status', '')}"
    return str(item)


class CatalogService:
    def __init__(self, session: Session, *, offline_seconds: int = 300) -> None:
        self.session = session
        self.offline_seconds = offline_seconds

    def list_assets(
        self,
        *,
        machine_ids: frozenset[str] | None = None,
        limit: int = 200,
        offset: int = 0,
    ) -> dict[str, Any]:
        machines = self.session.scalars(select(Machine).order_by(Machine.machine_id)).all()
        if machine_ids is not None:
            machines = [m for m in machines if m.machine_id in machine_ids]
        total = len(machines)
        machines = machines[offset : offset + limit]
        inventories = {
            row.machine_id: row
            for row in self.session.scalars(
                select(MachineInventory).where(
                    MachineInventory.machine_id.in_([m.machine_id for m in machines])
                )
            ).all()
        } if machines else {}
        items = []
        for machine in machines:
            inventory = inventories.get(machine.machine_id)
            report = inventory.report if inventory and isinstance(inventory.report, dict) else {}
            catalog = extract_catalog(report)
            items.append(
                {
                    "machine_id": machine.machine_id,
                    "name": machine.name,
                    "address": machine.address,
                    "transport": machine.transport,
                    "environment": machine.environment,
                    "tags": list(machine.tags or []),
                    "enabled": bool(machine.enabled),
                    "status": machine_status(
                        machine, offline_seconds=self.offline_seconds
                    ),
                    "last_seen_at": isoformat_z(machine.last_seen_at),
                    "inventory_received_at": (
                        isoformat_z(inventory.received_at) if inventory else None
                    ),
                    "catalog": catalog,
                    "counts": {
                        section: len(values) for section, values in catalog.items()
                    },
                }
            )
        return {"items": items, "total": total, "limit": limit, "offset": offset}

    def list_services(
        self,
        *,
        machine_ids: frozenset[str] | None = None,
    ) -> dict[str, Any]:
        machines = self.session.scalars(select(Machine).order_by(Machine.machine_id)).all()
        if machine_ids is not None:
            machines = [m for m in machines if m.machine_id in machine_ids]
        inventory_rows = self.session.scalars(select(MachineInventory)).all()
        by_machine = {
            row.machine_id: row.report
            if isinstance(row.report, dict)
            else {}
            for row in inventory_rows
        }
        services: dict[str, dict[str, Any]] = {}
        for machine in machines:
            report = by_machine.get(machine.machine_id, {})
            catalog = extract_catalog(report)
            for entry in catalog["services"]:
                if isinstance(entry, dict):
                    name = str(entry.get("name") or entry.get("service") or "").strip()
                else:
                    name = str(entry).strip()
                if not name:
                    continue
                bucket = services.setdefault(
                    name,
                    {
                        "service": name,
                        "machines": [],
                        "dependencies": [],
                        "details": [],
                    },
                )
                if machine.machine_id not in bucket["machines"]:
                    bucket["machines"].append(machine.machine_id)
                if isinstance(entry, dict):
                    bucket["details"].append(
                        {"machine_id": machine.machine_id, **redact_data(entry)}
                    )
            for dep in catalog["dependencies"]:
                if isinstance(dep, dict):
                    source = str(dep.get("from") or dep.get("service") or "").strip()
                    target = str(dep.get("to") or dep.get("dependency") or "").strip()
                    if source and target:
                        bucket = services.setdefault(
                            source,
                            {
                                "service": source,
                                "machines": [],
                                "dependencies": [],
                                "details": [],
                            },
                        )
                        if machine.machine_id not in bucket["machines"]:
                            bucket["machines"].append(machine.machine_id)
                        edge = {"machine_id": machine.machine_id, "to": target}
                        if edge not in bucket["dependencies"]:
                            bucket["dependencies"].append(edge)
        items = [services[name] for name in sorted(services)]
        return {"items": items, "total": len(items)}

    def get_drift(
        self,
        machine_id: str,
        *,
        from_snapshot_id: int | None = None,
        to_snapshot_id: int | None = None,
    ) -> dict[str, Any]:
        machine_service = MachineService(
            self.session, offline_seconds=self.offline_seconds
        )
        machine_service.get_machine(machine_id)
        rows = self.session.scalars(
            select(MachineInventorySnapshot)
            .where(MachineInventorySnapshot.machine_id == machine_id)
            .order_by(
                MachineInventorySnapshot.received_at.desc(),
                MachineInventorySnapshot.id.desc(),
            )
        ).all()
        if not rows:
            raise ApiError("NOT_FOUND", f"No inventory snapshots available for machine: {machine_id}")
        by_id = {row.id: row for row in rows}
        if to_snapshot_id is not None:
            target = by_id.get(to_snapshot_id)
            if target is None:
                raise ApiError("NOT_FOUND", f"Inventory snapshot not found: {machine_id}/{to_snapshot_id}")
        else:
            target = rows[0]
        if from_snapshot_id is not None:
            previous = by_id.get(from_snapshot_id)
            if previous is None:
                raise ApiError("NOT_FOUND", f"Inventory snapshot not found: {machine_id}/{from_snapshot_id}")
        else:
            index = next(idx for idx, row in enumerate(rows) if row.id == target.id)
            previous = rows[index + 1] if index + 1 < len(rows) else None
        if previous is None:
            return {
                "machine_id": machine_id,
                "available": False,
                "from_snapshot_id": None,
                "to_snapshot_id": target.id,
                "sections": {},
            }
        before = extract_catalog(previous.report)
        after = extract_catalog(target.report)
        sections: dict[str, Any] = {}
        for section in CATALOG_SECTIONS:
            before_items = {_canonical_item(item): item for item in before[section]}
            after_items = {_canonical_item(item): item for item in after[section]}
            added = [after_items[key] for key in sorted(after_items.keys() - before_items.keys())]
            removed = [before_items[key] for key in sorted(before_items.keys() - after_items.keys())]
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
        return {
            "machine_id": machine_id,
            "available": True,
            "from_snapshot_id": previous.id,
            "to_snapshot_id": target.id,
            "sections": sections,
            "drift": any(item["drift"] for item in sections.values()),
        }
