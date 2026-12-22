"""Unified Action Wrapper and action registry."""

from .registry import ActionContext, ActionDefinition, ActionError, ActionRegistry, build_default_registry
from .script_manifest import ManifestScript, ScriptManifestError, load_script_manifest
from .wrapper import (
    EXIT_CANCELLED,
    EXIT_EXECUTION_FAILED,
    EXIT_FORBIDDEN_TARGET,
    EXIT_IDEMPOTENCY,
    EXIT_OK,
    EXIT_TIMEOUT,
    EXIT_UNKNOWN_ACTION,
    EXIT_VALIDATION,
    ActionWrapper,
)

__all__ = [
    "ActionContext",
    "ActionDefinition",
    "ActionError",
    "ActionRegistry",
    "ActionWrapper",
    "build_default_registry",
    "ManifestScript",
    "ScriptManifestError",
    "load_script_manifest",
    "EXIT_OK",
    "EXIT_VALIDATION",
    "EXIT_UNKNOWN_ACTION",
    "EXIT_FORBIDDEN_TARGET",
    "EXIT_TIMEOUT",
    "EXIT_EXECUTION_FAILED",
    "EXIT_IDEMPOTENCY",
    "EXIT_CANCELLED",
]
