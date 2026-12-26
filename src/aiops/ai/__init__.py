"""Compatibility shim package for ``aiops.ai`` -> ``aiops.infrastructure.integrations.ai``."""

from aiops.infrastructure.integrations.ai import (
    AIDiagnosisOutput,
    AIValidationError,
    OpenClawAdapter,
    OpenClawClient,
    OpenClawError,
    PolicyResult,
    review_ai_output,
    validate_ai_output,
)

__all__ = [
    "AIDiagnosisOutput",
    "AIValidationError",
    "OpenClawAdapter",
    "OpenClawClient",
    "OpenClawError",
    "PolicyResult",
    "review_ai_output",
    "validate_ai_output",
]
