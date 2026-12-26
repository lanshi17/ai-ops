from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from aiops.action_wrapper.script_manifest import file_sha256
from aiops.action_wrapper.registry import build_default_registry
from aiops.action_wrapper.machine_router import build_machine_router
from aiops.config import Settings
from aiops.host_catalog import load_host_catalog
from aiops.machine_config import load_machine_registry
from aiops.machine_report import build_machine_report
from aiops.script_inventory import build_inventory, main as inventory_main
from aiops.script_paths import ScriptManifestError


def _write_script(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)
    return path


def test_unified_host_catalog_loads_roots_actions_and_policy(tmp_path: Path):
    root = tmp_path / "bin"
    managed = _write_script(root / "managed.sh", "#!/usr/bin/env bash\necho managed\n")
    ignored = _write_script(root / "ignored.sh", "#!/usr/bin/env bash\necho ignored\n")
    unmanaged = _write_script(root / "other.sh", "#!/usr/bin/env bash\necho other\n")
    catalog_path = tmp_path / "catalog.yaml"
    catalog_path.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "roots": [str(root)],
                "actions": [
                    {
                        "action": "test.check",
                        "script": str(managed),
                        "sha256": file_sha256(managed),
                        "reference": "bin/managed.sh",
                        "source": "test",
                        "category": "test",
                        "risk_level": "low",
                        "requires_human": False,
                        "auto_execute": True,
                        "read_only": True,
                        "deduplicate": False,
                        "timeout_seconds": 10,
                        "schema": {
                            "type": "object",
                            "properties": {},
                            "required": [],
                            "additionalProperties": False,
                        },
                        "argv": ["--check"],
                    }
                ],
                "ignored": [
                    {
                        "pattern": str(ignored),
                        "category": "out_of_scope",
                        "reason": "test ignored script",
                    }
                ],
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    catalog = load_host_catalog(catalog_path=catalog_path)
    assert catalog.roots == [str(root.resolve())]
    assert list(catalog.actions) == ["test.check"]
    assert catalog.ignored[0]["category"] == "out_of_scope"

    inventory = build_inventory(
        roots=catalog.roots,
        catalog_path=catalog_path,
        machine_id="test-host",
        max_depth=3,
    )
    statuses = {item["path"]: item["status"] for item in inventory["scripts"]}
    assert statuses[str(managed.resolve())] == "managed"
    assert statuses[str(ignored.resolve())] == "ignored"
    assert statuses[str(unmanaged.resolve())] == "unmanaged"
    assert inventory["ok"] is True
    assert inventory["manifest_scripts"][0]["status"] == "ok"
    assert inventory["policy_rule_count"] == 1


def test_inventory_cli_accepts_unified_catalog(tmp_path: Path, capsys):
    root = tmp_path / "bin"
    script = _write_script(root / "check.sh", "#!/usr/bin/env bash\necho ok\n")
    catalog_path = tmp_path / "catalog.yaml"
    catalog_path.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "roots": [str(root)],
                "actions": [
                    {
                        "action": "test.check",
                        "script": str(script),
                        "sha256": file_sha256(script),
                        "reference": "bin/check.sh",
                        "source": "test",
                        "category": "test",
                        "risk_level": "low",
                        "requires_human": False,
                        "auto_execute": True,
                        "read_only": True,
                        "deduplicate": False,
                        "schema": {
                            "type": "object",
                            "properties": {},
                            "required": [],
                            "additionalProperties": False,
                        },
                        "argv": [],
                    }
                ],
                "ignored": [],
            }
        ),
        encoding="utf-8",
    )
    exit_code = inventory_main(
        ["--catalog", str(catalog_path), "--machine-id", "catalog-host"]
    )
    assert exit_code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["manifest"] == str(catalog_path.resolve())
    assert payload["counts"]["managed"] == 1
    assert payload["counts"]["unmanaged"] == 0


def test_host_catalog_rejects_invalid_shapes(tmp_path: Path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("schema_version: 1\nactions: []\nscripts: []\n", encoding="utf-8")
    with pytest.raises(ScriptManifestError):
        load_host_catalog(catalog_path=bad)
    bad.write_text("schema_version: 2\nroots: []\n", encoding="utf-8")
    with pytest.raises(ScriptManifestError):
        load_host_catalog(catalog_path=bad)
    bad.write_text("schema_version: 1\nunknown: true\n", encoding="utf-8")
    with pytest.raises(ScriptManifestError):
        load_host_catalog(catalog_path=bad)


def test_machine_report_and_registry_use_unified_catalog(tmp_path: Path):
    root = tmp_path / "bin"
    script = _write_script(root / "check.sh", "#!/usr/bin/env bash\necho ok\n")
    catalog_path = tmp_path / "catalog.yaml"
    catalog_path.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "roots": [str(root)],
                "actions": [
                    {
                        "action": "test.catalog_check",
                        "script": str(script),
                        "sha256": file_sha256(script),
                        "reference": "bin/check.sh",
                        "source": "test",
                        "category": "test",
                        "risk_level": "low",
                        "requires_human": False,
                        "auto_execute": True,
                        "read_only": True,
                        "deduplicate": False,
                        "schema": {
                            "type": "object",
                            "properties": {},
                            "required": [],
                            "additionalProperties": False,
                        },
                        "argv": [],
                    }
                ],
                "ignored": [],
            }
        ),
        encoding="utf-8",
    )
    report = build_machine_report(
        machine_id="catalog-host",
        roots=[],
        host_catalog_path=catalog_path,
        runtime_audit=False,
        secret_scan=False,
    )
    assert report["roots"] == [str(root.resolve())]
    assert report["counts"]["managed"] == 1
    assert report["counts"]["unmanaged"] == 0
    assert report["action_catalog"][0]["name"] == "test.catalog_check"
    registry = build_default_registry(Settings(host_catalog=str(catalog_path)))
    definition = registry.get("test.catalog_check")
    assert definition is not None
    assert definition.risk_level == "low"


def test_machine_router_loads_unified_catalog_per_machine(tmp_path: Path):
    local_script = _write_script(
        tmp_path / "bin" / "local-check.sh",
        "#!/usr/bin/env bash\necho local\n",
    )
    remote_script = "/opt/aiops/remote-check.sh"
    local_catalog = tmp_path / "local-catalog.yaml"
    remote_catalog = tmp_path / "remote-catalog.yaml"
    schema = {
        "type": "object",
        "properties": {},
        "required": [],
        "additionalProperties": False,
    }
    local_catalog.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "roots": [str(tmp_path / "bin")],
                "actions": [
                    {
                        "action": "test.local_catalog",
                        "script": str(local_script),
                        "sha256": file_sha256(local_script),
                        "reference": "bin/local-check.sh",
                        "source": "test",
                        "category": "test",
                        "risk_level": "low",
                        "requires_human": False,
                        "auto_execute": True,
                        "read_only": True,
                        "deduplicate": False,
                        "timeout_seconds": 5,
                        "schema": schema,
                        "argv": [],
                    }
                ],
                "ignored": [],
            }
        ),
        encoding="utf-8",
    )
    remote_catalog.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "actions": [
                    {
                        "action": "test.remote_catalog",
                        "script": remote_script,
                        "reference": "scripts/remote-check.sh",
                        "source": "test",
                        "category": "test",
                        "risk_level": "low",
                        "requires_human": False,
                        "auto_execute": False,
                        "read_only": False,
                        "deduplicate": False,
                        "timeout_seconds": 5,
                        "schema": schema,
                        "argv": [],
                    }
                ],
                "ignored": [],
            }
        ),
        encoding="utf-8",
    )
    registry_path = tmp_path / "machines.yaml"
    registry_path.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "machines": [
                    {
                        "machine_id": "local-catalog",
                        "name": "local-catalog",
                        "address": "localhost",
                        "transport": "local",
                        "catalog": str(local_catalog),
                    },
                    {
                        "machine_id": "remote-catalog",
                        "name": "remote-catalog",
                        "address": "remote-catalog.example.invalid",
                        "transport": "ssh",
                        "catalog": str(remote_catalog),
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    registry = load_machine_registry(registry_path)
    assert registry.get("local-catalog").catalog_path == local_catalog.resolve()
    assert registry.describe()[0]["catalog"] == str(local_catalog.resolve())
    router = build_machine_router(
        Settings(
            machine_registry=str(registry_path),
            allowed_targets=("local",),
        )
    )
    assert router is not None
    local = router.resolve("local-catalog")
    remote = router.resolve("remote-catalog")
    assert local is not None and remote is not None
    assert router.routing_for(local).actions == frozenset({"test.local_catalog"})
    assert router.routing_for(remote).actions == frozenset({"test.remote_catalog"})
    assert router.routing_for(remote).registry.get("test.remote_catalog") is not None
    described = {item["machine_id"]: item for item in router.describe()}
    assert described["local-catalog"]["catalog"] == str(local_catalog.resolve())
    assert described["remote-catalog"]["actions"] == ["test.remote_catalog"]

    conflict_path = tmp_path / "conflict.yaml"
    conflict_path.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "machines": [
                    {
                        "machine_id": "conflict",
                        "address": "localhost",
                        "transport": "local",
                        "manifest": str(local_catalog),
                        "catalog": str(local_catalog),
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(Exception, match="either manifest or catalog"):
        load_machine_registry(conflict_path)
