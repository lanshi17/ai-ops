"""Deployment-side machine registry configuration for target routing."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from aiops.infrastructure.execution.runners.base import HOST_RE
from aiops.infrastructure.script_paths import ScriptManifestError, expand_script_path

MACHINE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
ENVIRONMENT_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
TARGET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,255}$")
ALLOWED_FIELDS = {
    "machine_id",
    "name",
    "address",
    "transport",
    "environment",
    "tags",
    "aliases",
    "enabled",
    "description",
    "ssh_user",
    "ssh_port",
    "ssh_key_env",
    "manifest",
    "catalog",
}


class MachineConfigError(ValueError):
    """Raised when the machine registry configuration is invalid."""


@dataclass(frozen=True)
class MachineDefinition:
    machine_id: str
    name: str
    address: str
    transport: str
    environment: str = "production"
    tags: tuple[str, ...] = ()
    aliases: tuple[str, ...] = ()
    enabled: bool = True
    description: str | None = None
    ssh_user: str | None = None
    ssh_port: int = 22
    ssh_key_env: str | None = None
    manifest_path: Path | None = None
    catalog_path: Path | None = None

    @property
    def identifiers(self) -> tuple[str, ...]:
        values: list[str] = [self.machine_id, self.address, self.name, *self.aliases]
        result: list[str] = []
        for value in values:
            if value and value not in result and TARGET_RE.fullmatch(value):
                result.append(value)
        return tuple(result)


@dataclass(frozen=True)
class MachineRegistry:
    machines: tuple[MachineDefinition, ...] = field(default_factory=tuple)
    _by_identifier: dict[str, MachineDefinition] = field(default_factory=dict, repr=False, compare=False)

    def __post_init__(self) -> None:
        mapping: dict[str, MachineDefinition] = {}
        for machine in self.machines:
            for identifier in machine.identifiers:
                existing = mapping.get(identifier)
                if existing is not None and existing.machine_id != machine.machine_id:
                    raise MachineConfigError(
                        f"target identifier {identifier!r} is used by both "
                        f"{existing.machine_id} and {machine.machine_id}"
                    )
                mapping[identifier] = machine
        object.__setattr__(self, "_by_identifier", mapping)

    def resolve(self, target: str) -> MachineDefinition | None:
        return self._by_identifier.get(target)

    def get(self, machine_id: str) -> MachineDefinition | None:
        for machine in self.machines:
            if machine.machine_id == machine_id:
                return machine
        return None

    def identifiers(self) -> frozenset[str]:
        return frozenset(self._by_identifier)

    def describe(self) -> list[dict[str, Any]]:
        return [
            {
                "machine_id": machine.machine_id,
                "name": machine.name,
                "address": machine.address,
                "transport": machine.transport,
                "environment": machine.environment,
                "tags": list(machine.tags),
                "aliases": list(machine.aliases),
                "enabled": machine.enabled,
                "manifest": str(machine.manifest_path) if machine.manifest_path else None,
                "catalog": str(machine.catalog_path) if machine.catalog_path else None,
            }
            for machine in self.machines
        ]


def _clean_text(value: Any, field_name: str, *, max_length: int = 256) -> str:
    if not isinstance(value, str) or not value.strip():
        raise MachineConfigError(f"{field_name} must be a non-empty string")
    text = value.strip()
    if any(ord(char) < 32 or ord(char) == 127 for char in text):
        raise MachineConfigError(f"{field_name} must not contain control characters")
    if len(text) > max_length:
        raise MachineConfigError(f"{field_name} exceeds {max_length} characters")
    return text


def _string_list(value: Any, field_name: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        raise MachineConfigError(f"{field_name} must be a list of strings")
    items: list[str] = []
    for item in value:
        text = _clean_text(item, field_name, max_length=64)
        if text not in items:
            items.append(text)
    return tuple(items)


def load_machine_registry(registry_path: str | Path) -> MachineRegistry:
    path = Path(registry_path).expanduser().resolve()
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise MachineConfigError(f"unable to read machine registry {path}: {exc}") from exc
    try:
        document = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise MachineConfigError(f"machine registry is not valid YAML: {exc}") from exc
    if not isinstance(document, dict):
        raise MachineConfigError("machine registry root must be an object")
    if document.get("schema_version") != 1:
        raise MachineConfigError("machine registry schema_version must be 1")
    entries = document.get("machines")
    if not isinstance(entries, list) or not entries:
        raise MachineConfigError("machine registry machines must be a non-empty list")

    definitions: list[MachineDefinition] = []
    seen_ids: set[str] = set()
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise MachineConfigError(f"machine entry #{index} must be an object")
        unknown = set(entry) - ALLOWED_FIELDS
        if unknown:
            raise MachineConfigError(
                f"machine entry #{index}: unknown fields: {', '.join(sorted(unknown))}"
            )
        machine_id = entry.get("machine_id")
        if not isinstance(machine_id, str) or not MACHINE_ID_RE.fullmatch(machine_id):
            raise MachineConfigError(
                f"machine entry #{index}: machine_id must match {MACHINE_ID_RE.pattern}"
            )
        if machine_id in seen_ids:
            raise MachineConfigError(f"duplicate machine_id: {machine_id}")
        seen_ids.add(machine_id)
        transport = entry.get("transport", "local")
        if transport not in {"local", "ssh"}:
            raise MachineConfigError(f"machine {machine_id}: transport must be local or ssh")
        name = _clean_text(entry.get("name") or machine_id, f"machine {machine_id} name", max_length=128)
        raw_address = entry.get("address")
        if transport == "local" and raw_address is None:
            raw_address = "localhost"
        address = _clean_text(raw_address, f"machine {machine_id} address", max_length=255)
        if not HOST_RE.fullmatch(address):
            raise MachineConfigError(f"machine {machine_id}: invalid address")
        environment = _clean_text(
            entry.get("environment") or "production",
            f"machine {machine_id} environment",
            max_length=64,
        )
        if not ENVIRONMENT_RE.fullmatch(environment):
            raise MachineConfigError(f"machine {machine_id}: invalid environment")
        tags = _string_list(entry.get("tags"), f"machine {machine_id} tags")
        aliases = _string_list(entry.get("aliases"), f"machine {machine_id} aliases")
        for alias in aliases:
            if not TARGET_RE.fullmatch(alias):
                raise MachineConfigError(f"machine {machine_id}: invalid alias {alias!r}")
        enabled = entry.get("enabled", True)
        if not isinstance(enabled, bool):
            raise MachineConfigError(f"machine {machine_id}: enabled must be a boolean")
        description = entry.get("description")
        if description is not None:
            description = _clean_text(description, f"machine {machine_id} description", max_length=2000)
        ssh_user = entry.get("ssh_user")
        if ssh_user is not None:
            ssh_user = _clean_text(ssh_user, f"machine {machine_id} ssh_user", max_length=128)
        ssh_port = entry.get("ssh_port", 22)
        if isinstance(ssh_port, bool) or not isinstance(ssh_port, int) or not 1 <= ssh_port <= 65535:
            raise MachineConfigError(f"machine {machine_id}: ssh_port must be between 1 and 65535")
        ssh_key_env = entry.get("ssh_key_env")
        if ssh_key_env is not None:
            if not isinstance(ssh_key_env, str) or not ENV_NAME_RE.fullmatch(ssh_key_env):
                raise MachineConfigError(
                    f"machine {machine_id}: ssh_key_env must be an environment variable name"
                )
        manifest_path: Path | None = None
        catalog_path: Path | None = None
        if entry.get("manifest") is not None:
            try:
                manifest_path = expand_script_path(entry["manifest"], base_dir=path.parent)
            except ScriptManifestError as exc:
                raise MachineConfigError(f"machine {machine_id}: {exc}") from exc
        if entry.get("catalog") is not None:
            if manifest_path is not None:
                raise MachineConfigError(
                    f"machine {machine_id}: declare either manifest or catalog, not both"
                )
            try:
                catalog_path = expand_script_path(entry["catalog"], base_dir=path.parent)
            except ScriptManifestError as exc:
                raise MachineConfigError(f"machine {machine_id}: {exc}") from exc
        definitions.append(
            MachineDefinition(
                machine_id=machine_id,
                name=name,
                address=address,
                transport=transport,
                environment=environment,
                tags=tags,
                aliases=aliases,
                enabled=enabled,
                description=description,
                ssh_user=ssh_user,
                ssh_port=ssh_port,
                ssh_key_env=ssh_key_env,
                manifest_path=manifest_path,
                catalog_path=catalog_path,
            )
        )
    return MachineRegistry(tuple(definitions))
