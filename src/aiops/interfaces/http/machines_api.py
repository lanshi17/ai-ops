"""Machine registry, heartbeat and inventory API router."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from aiops.domain.errors import ApiError
from aiops.application.identity import Principal
from aiops.application.machines import MachineService
from aiops.contracts.schemas import MachineCreate, MachineUpdate, ResourceSnapshotCreate


def build_machines_router(
    *,
    authenticate,
    require_role,
    get_machine_service,
    _machine_scope,
    _require_machine_access,
    _request_id,
) -> APIRouter:
    router = APIRouter()
    # ---------------------------------------------------------------- machines

    @router.get("/api/v1/machines")
    def list_machines(
        enabled: bool | None = Query(default=None),
        transport: str | None = Query(default=None),
        environment: str | None = Query(default=None),
        tag: str | None = Query(default=None),
        q: str | None = Query(default=None, max_length=200),
        status: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        principal: Principal = Depends(authenticate),
        machines: MachineService = Depends(get_machine_service),
    ) -> dict[str, Any]:
        return machines.list_machines(
            enabled=enabled,
            transport=transport,
            environment=environment,
            tag=tag,
            q=q,
            status=status,
            machine_ids=_machine_scope(principal),
            limit=limit,
            offset=offset,
        )

    @router.get("/api/v1/machines/{machine_id}")
    def get_machine(
        machine_id: str,
        principal: Principal = Depends(authenticate),
        machines: MachineService = Depends(get_machine_service),
    ) -> dict[str, Any]:
        _require_machine_access(principal, machine_id)
        return machines.get_machine(machine_id)

    @router.post("/api/v1/machines")
    def create_machine(
        payload: MachineCreate,
        request: Request,
        principal: Principal = Depends(authenticate),
        machines: MachineService = Depends(get_machine_service),
    ) -> dict[str, Any]:
        require_role(principal, "admin")
        return machines.create_machine(
            machine_id=payload.machine_id,
            name=payload.name,
            address=payload.address,
            transport=payload.transport,
            environment=payload.environment,
            tags=payload.tags,
            aliases=payload.aliases,
            enabled=payload.enabled,
            description=payload.description,
            ssh_user=payload.ssh_user,
            ssh_port=payload.ssh_port,
            ssh_key_env=payload.ssh_key_env,
            manifest_path=payload.manifest_path,
            actor=principal.username,
            actor_role=principal.role,
            request_id=_request_id(request),
        )

    @router.patch("/api/v1/machines/{machine_id}")
    def update_machine(
        machine_id: str,
        payload: MachineUpdate,
        request: Request,
        principal: Principal = Depends(authenticate),
        machines: MachineService = Depends(get_machine_service),
    ) -> dict[str, Any]:
        require_role(principal, "admin")
        fields = payload.model_fields_set
        return machines.update_machine(
            machine_id,
            name=payload.name if "name" in fields else None,
            description=payload.description if "description" in fields else None,
            enabled=payload.enabled if "enabled" in fields else None,
            environment=payload.environment if "environment" in fields else None,
            tags=payload.tags if "tags" in fields else None,
            aliases=payload.aliases if "aliases" in fields else None,
            address=payload.address if "address" in fields else None,
            transport=payload.transport if "transport" in fields else None,
            ssh_user=payload.ssh_user if "ssh_user" in fields else None,
            ssh_port=payload.ssh_port if "ssh_port" in fields else None,
            ssh_key_env=payload.ssh_key_env if "ssh_key_env" in fields else None,
            manifest_path=payload.manifest_path if "manifest_path" in fields else None,
            actor=principal.username,
            actor_role=principal.role,
            request_id=_request_id(request),
        )

    @router.post("/api/v1/machines/{machine_id}/heartbeat")
    def machine_heartbeat(
        machine_id: str,
        principal: Principal = Depends(authenticate),
        machines: MachineService = Depends(get_machine_service),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        _require_machine_access(principal, machine_id)
        return machines.heartbeat(machine_id)

    @router.post("/api/v1/machines/{machine_id}/inventory")
    def report_machine_inventory(
        machine_id: str,
        payload: dict[str, Any],
        request: Request,
        principal: Principal = Depends(authenticate),
        machines: MachineService = Depends(get_machine_service),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        _require_machine_access(principal, machine_id)
        return machines.record_inventory(
            machine_id,
            payload,
            actor=principal.username,
            actor_role=principal.role,
            request_id=_request_id(request),
            max_bytes=request.app.state.settings.max_request_bytes,
        )

    @router.post("/api/v1/machines/{machine_id}/resources")
    def report_machine_resources(
        machine_id: str,
        payload: ResourceSnapshotCreate,
        request: Request,
        principal: Principal = Depends(authenticate),
        machines: MachineService = Depends(get_machine_service),
    ) -> JSONResponse:
        require_role(principal, "operator")
        _require_machine_access(principal, machine_id)
        result = machines.record_resources(
            machine_id,
            payload,
            actor=principal.username,
            actor_role=principal.role,
            request_id=_request_id(request),
        )
        return JSONResponse(
            status_code=200 if result.get("idempotent") else 201,
            content=result,
        )

    @router.get("/api/v1/machines/{machine_id}/resources")
    def get_machine_resources(
        machine_id: str,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        principal: Principal = Depends(authenticate),
        machines: MachineService = Depends(get_machine_service),
    ) -> dict[str, Any]:
        _require_machine_access(principal, machine_id)
        return machines.get_resources(machine_id, limit=limit, offset=offset)

    @router.get("/api/v1/machines/{machine_id}/inventory")
    def get_machine_inventory(
        machine_id: str,
        principal: Principal = Depends(authenticate),
        machines: MachineService = Depends(get_machine_service),
    ) -> dict[str, Any]:
        _require_machine_access(principal, machine_id)
        return machines.get_inventory(machine_id)

    @router.get("/api/v1/machines/{machine_id}/inventory/history")
    def machine_inventory_history(
        machine_id: str,
        limit: int = Query(default=50, ge=1, le=100),
        offset: int = Query(default=0, ge=0),
        principal: Principal = Depends(authenticate),
        machines: MachineService = Depends(get_machine_service),
    ) -> dict[str, Any]:
        _require_machine_access(principal, machine_id)
        return machines.list_inventory_history(
            machine_id, limit=limit, offset=offset
        )

    @router.get("/api/v1/machines/{machine_id}/inventory/snapshots")
    def machine_inventory_snapshots(
        machine_id: str,
        limit: int = Query(default=20, ge=1, le=100),
        offset: int = Query(default=0, ge=0),
        principal: Principal = Depends(authenticate),
        machines: MachineService = Depends(get_machine_service),
    ) -> dict[str, Any]:
        _require_machine_access(principal, machine_id)
        return machines.list_inventory_snapshots(
            machine_id, limit=limit, offset=offset
        )

    @router.get("/api/v1/machines/{machine_id}/inventory/snapshots/{snapshot_id}")
    def machine_inventory_snapshot_detail(
        machine_id: str,
        snapshot_id: int,
        principal: Principal = Depends(authenticate),
        machines: MachineService = Depends(get_machine_service),
    ) -> dict[str, Any]:
        _require_machine_access(principal, machine_id)
        return machines.get_inventory_snapshot(machine_id, snapshot_id)

    @router.get("/api/v1/machines/{machine_id}/inventory/diff")
    def machine_inventory_diff(
        machine_id: str,
        from_snapshot_id: int | None = Query(default=None, ge=1),
        to_snapshot_id: int | None = Query(default=None, ge=1),
        principal: Principal = Depends(authenticate),
        machines: MachineService = Depends(get_machine_service),
    ) -> dict[str, Any]:
        _require_machine_access(principal, machine_id)
        return machines.get_inventory_diff(
            machine_id,
            from_snapshot_id=from_snapshot_id,
            to_snapshot_id=to_snapshot_id,
        )

    @router.get("/api/v1/machines/{machine_id}/scripts")
    def list_machine_scripts(
        machine_id: str,
        status: str | None = Query(default=None),
        policy_category: str | None = Query(default=None),
        q: str | None = Query(default=None),
        limit: int = Query(default=200, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        include_details: bool = Query(default=True),
        principal: Principal = Depends(authenticate),
        machines: MachineService = Depends(get_machine_service),
    ) -> dict[str, Any]:
        _require_machine_access(principal, machine_id)
        return machines.list_machine_scripts(
            machine_id,
            status=status,
            policy_category=policy_category,
            q=q,
            limit=limit,
            offset=offset,
            include_details=include_details,
        )

    @router.get("/api/v1/machines/{machine_id}/inventory/runtime-findings")
    def list_machine_runtime_findings(
        machine_id: str,
        limit: int = Query(default=50, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        principal: Principal = Depends(authenticate),
        machines: MachineService = Depends(get_machine_service),
    ) -> dict[str, Any]:
        _require_machine_access(principal, machine_id)
        return machines.list_inventory_collection(
            machine_id,
            kind="runtime-findings",
            limit=limit,
            offset=offset,
        )

    @router.get("/api/v1/machines/{machine_id}/inventory/secret-findings")
    def list_machine_secret_findings(
        machine_id: str,
        limit: int = Query(default=50, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        principal: Principal = Depends(authenticate),
        machines: MachineService = Depends(get_machine_service),
    ) -> dict[str, Any]:
        _require_machine_access(principal, machine_id)
        return machines.list_inventory_collection(
            machine_id,
            kind="secret-findings",
            limit=limit,
            offset=offset,
        )

    @router.get("/api/v1/machines/{machine_id}/inventory/secret-unreadable")
    def list_machine_secret_unreadable(
        machine_id: str,
        limit: int = Query(default=50, ge=1, le=100),
        offset: int = Query(default=0, ge=0),
        principal: Principal = Depends(authenticate),
        machines: MachineService = Depends(get_machine_service),
    ) -> dict[str, Any]:
        _require_machine_access(principal, machine_id)
        return machines.list_inventory_collection(
            machine_id,
            kind="secret-unreadable",
            limit=limit,
            offset=offset,
        )

    @router.get("/api/v1/machines/{machine_id}/inventory/unreadable")
    def list_machine_unreadable(
        machine_id: str,
        limit: int = Query(default=50, ge=1, le=100),
        offset: int = Query(default=0, ge=0),
        principal: Principal = Depends(authenticate),
        machines: MachineService = Depends(get_machine_service),
    ) -> dict[str, Any]:
        _require_machine_access(principal, machine_id)
        return machines.list_inventory_collection(
            machine_id,
            kind="unreadable",
            limit=limit,
            offset=offset,
        )

    @router.get("/api/v1/machines/{machine_id}/inventory/duplicate-groups")
    def list_machine_duplicate_groups(
        machine_id: str,
        limit: int = Query(default=50, ge=1, le=100),
        offset: int = Query(default=0, ge=0),
        principal: Principal = Depends(authenticate),
        machines: MachineService = Depends(get_machine_service),
    ) -> dict[str, Any]:
        _require_machine_access(principal, machine_id)
        return machines.list_inventory_collection(
            machine_id,
            kind="duplicate-groups",
            limit=limit,
            offset=offset,
        )

    @router.get("/api/v1/machines/{machine_id}/actions")
    def list_machine_actions(
        machine_id: str,
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        principal: Principal = Depends(authenticate),
        machines: MachineService = Depends(get_machine_service),
    ) -> dict[str, Any]:
        _require_machine_access(principal, machine_id)
        return machines.list_machine_actions(
            machine_id,
            request.app.state.settings,
            limit=limit,
            offset=offset,
        )

    return router
