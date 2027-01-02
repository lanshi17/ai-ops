package dev.lanshi.aiops.infrastructure.persistence;

import java.time.Instant;

/**
 * Persistence snapshot of a maintenance window.
 */
public record MaintenanceWindowRecord(
    long id,
    String windowId,
    String name,
    String machineId,
    String service,
    String alertName,
    Instant startsAt,
    Instant endsAt,
    String reason,
    boolean active,
    String createdBy,
    Instant createdAt
) {

    public MaintenanceWindowRecord withActive(boolean newActive) {
        return new MaintenanceWindowRecord(
            id,
            windowId,
            name,
            machineId,
            service,
            alertName,
            startsAt,
            endsAt,
            reason,
            newActive,
            createdBy,
            createdAt
        );
    }
}
