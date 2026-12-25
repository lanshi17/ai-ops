"""Incident API domain service composition (see service_* mixins)."""

from __future__ import annotations

from .service_base import IncidentServiceBase
from .service_callbacks import IncidentCallbackMixin
from .service_common import (
    ACTIVE_INCIDENT_STATUSES,
    DEFAULT_APPROVAL_TTL,
    STAGE_BY_STATUS,
    UNBOUND_PARAMS_HASH,
)
from .service_execution import IncidentExecutionMixin
from .service_intake import IncidentIntakeMixin
from .service_lifecycle import IncidentLifecycleMixin


class IncidentService(
    IncidentServiceBase,
    IncidentIntakeMixin,
    IncidentLifecycleMixin,
    IncidentExecutionMixin,
    IncidentCallbackMixin,
):
    """Composed application service preserving the original public API."""

    pass
