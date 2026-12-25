"""SQLAlchemy persistence models (re-exported by domain module)."""

from __future__ import annotations

from .models_core import (
    Incident,
    IncidentEvent,
    IncidentApproval,
    IdempotencyRecord,
    CallbackDelivery,
    User,
    UserToken,
    UserSession,
)
from .models_operations import (
    Machine,
    MachineInventory,
    MachineInventorySnapshot,
    PlatformAuditEvent,
    FeishuMessageReceipt,
    Job,
    JobLog,
    MaintenanceWindow,
    ScheduledOp,
    BatchRollout,
    ChangeRecord,
    OutboxEvent,
)
from .models_governance import (
    KnowledgeEntry,
    SecretReference,
    BreakGlassGrant,
)

__all__ = [
    "Incident",
    "IncidentEvent",
    "IncidentApproval",
    "IdempotencyRecord",
    "CallbackDelivery",
    "User",
    "UserToken",
    "UserSession",
    "Machine",
    "MachineInventory",
    "MachineInventorySnapshot",
    "PlatformAuditEvent",
    "FeishuMessageReceipt",
    "Job",
    "JobLog",
    "MaintenanceWindow",
    "ScheduledOp",
    "BatchRollout",
    "ChangeRecord",
    "OutboxEvent",
    "KnowledgeEntry",
    "SecretReference",
    "BreakGlassGrant",
]
