"""Incident API domain service composition (see service_* mixins)."""

from __future__ import annotations

from aiops.application.services.base import IncidentServiceBase
from aiops.application.services.callbacks import IncidentCallbackMixin
from aiops.application.services.common import ACTIVE_INCIDENT_STATUSES, DEFAULT_APPROVAL_TTL, STAGE_BY_STATUS, UNBOUND_PARAMS_HASH
from aiops.application.services.dsh_pi_permissions import IncidentDshPiPermissionMixin
from aiops.application.services.execution import IncidentExecutionMixin
from aiops.application.services.intake import IncidentIntakeMixin
from aiops.application.services.lifecycle import IncidentLifecycleMixin


class IncidentService(
    IncidentServiceBase,
    IncidentIntakeMixin,
    IncidentLifecycleMixin,
    IncidentExecutionMixin,
    IncidentDshPiPermissionMixin,
    IncidentCallbackMixin,
):
    """Composed application service preserving the original public API."""

    pass
