from __future__ import annotations

import ast
import importlib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src" / "aiops"
LAYERS = ("domain", "contracts", "application", "infrastructure", "interfaces", "workers")
ALLOWED = {
    "domain": {"domain"},
    "contracts": {"contracts", "domain"},
    "application": {"application", "domain", "contracts", "infrastructure"},
    "infrastructure": {"infrastructure", "domain", "contracts"},
    "interfaces": {"interfaces", "application", "domain", "contracts", "infrastructure"},
    "workers": {"workers", "application", "domain", "contracts", "infrastructure"},
}


def _layer_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            module = node.module or ""
            parts = module.split(".")
            if parts and parts[0] == "aiops":
                if len(parts) > 1:
                    imported.add(parts[1])
        elif isinstance(node, ast.Import):
            for alias in node.names:
                parts = alias.name.split(".")
                if parts and parts[0] == "aiops" and len(parts) > 1:
                    imported.add(parts[1])
    return imported


@pytest.mark.parametrize("layer", LAYERS)
def test_layered_directories_enforce_dependency_direction(layer: str):
    layer_dir = SRC / layer
    assert layer_dir.is_dir()
    violations: list[str] = []
    for path in sorted(layer_dir.rglob("*.py")):
        imported = _layer_imports(path)
        forbidden = imported - ALLOWED[layer] - {"__pycache__"}
        if forbidden:
            violations.append(f"{path.relative_to(REPO)} -> {sorted(forbidden)}")
    assert not violations, "\n".join(violations)


def test_legacy_module_paths_are_compatibility_aliases():
    assert importlib.import_module("aiops.service") is importlib.import_module(
        "aiops.application.services.service"
    )
    assert importlib.import_module("aiops.api") is importlib.import_module(
        "aiops.interfaces.http.api"
    )
    assert importlib.import_module("aiops.models") is importlib.import_module(
        "aiops.infrastructure.persistence.models"
    )
    assert importlib.import_module("aiops.action_wrapper.registry") is (
        importlib.import_module(
            "aiops.infrastructure.execution.action_wrapper.registry"
        )
    )
    assert importlib.import_module("aiops.ai.dsh_pi") is importlib.import_module(
        "aiops.infrastructure.integrations.ai.dsh_pi"
    )
    assert importlib.import_module("aiops.approvals.notification") is importlib.import_module(
        "aiops.infrastructure.integrations.approvals.notification"
    )
    assert importlib.import_module("aiops.machine_agent") is importlib.import_module(
        "aiops.workers.machine_agent"
    )
