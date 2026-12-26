"""Compatibility shim package for ``aiops.approvals`` -> ``aiops.infrastructure.integrations.approvals``."""

from aiops.infrastructure.integrations.approvals import (
    CallbackEnvelope,
    NotificationAdapter,
    NotificationError,
    NotificationHubClient,
    build_approval_notification,
    normalize_callback_payload,
)

__all__ = [
    "CallbackEnvelope",
    "NotificationAdapter",
    "NotificationError",
    "NotificationHubClient",
    "build_approval_notification",
    "normalize_callback_payload",
]
