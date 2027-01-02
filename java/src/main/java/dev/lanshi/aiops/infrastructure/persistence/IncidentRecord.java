package dev.lanshi.aiops.infrastructure.persistence;

import java.time.Instant;
import java.util.Map;

/**
 * Persistence snapshot of an incident row.
 */
public record IncidentRecord(
    long id,
    String incidentId,
    String source,
    String fingerprint,
    String service,
    String target,
    String severity,
    String status,
    Map<String, Object> alert,
    Map<String, Object> triageGuidance,
    Map<String, Object> aiDiagnosis,
    Map<String, Object> resolution,
    Instant occurredAt,
    Instant createdAt,
    Instant updatedAt,
    Instant closedAt,
    int dedupCount,
    String machineId,
    String dshPiPermissionMode
) {

    public IncidentRecord {
        alert = alert == null
            ? Map.of()
            : java.util.Collections.unmodifiableMap(
                new java.util.LinkedHashMap<>(alert)
            );
    }

    public IncidentRecord withStatus(
        String newStatus,
        Instant now,
        Instant newClosedAt
    ) {
        return new IncidentRecord(
            id,
            incidentId,
            source,
            fingerprint,
            service,
            target,
            severity,
            newStatus,
            alert,
            triageGuidance,
            aiDiagnosis,
            resolution,
            occurredAt,
            createdAt,
            now,
            newClosedAt,
            dedupCount,
            machineId,
            dshPiPermissionMode
        );
    }

    public IncidentRecord withResolution(
        Map<String, Object> newResolution,
        Instant now
    ) {
        return new IncidentRecord(
            id,
            incidentId,
            source,
            fingerprint,
            service,
            target,
            severity,
            status,
            alert,
            triageGuidance,
            aiDiagnosis,
            newResolution,
            occurredAt,
            createdAt,
            now,
            closedAt,
            dedupCount,
            machineId,
            dshPiPermissionMode
        );
    }

    public IncidentRecord withUpdatedAt(Instant now) {
        return new IncidentRecord(
            id,
            incidentId,
            source,
            fingerprint,
            service,
            target,
            severity,
            status,
            alert,
            triageGuidance,
            aiDiagnosis,
            resolution,
            occurredAt,
            createdAt,
            now,
            closedAt,
            dedupCount,
            machineId,
            dshPiPermissionMode
        );
    }

    public IncidentRecord withDedupCount(int count, Instant now) {
        return new IncidentRecord(
            id,
            incidentId,
            source,
            fingerprint,
            service,
            target,
            severity,
            status,
            alert,
            triageGuidance,
            aiDiagnosis,
            resolution,
            occurredAt,
            createdAt,
            now,
            closedAt,
            count,
            machineId,
            dshPiPermissionMode
        );
    }

    public IncidentRecord withAiDiagnosis(
        Map<String, Object> diagnosis,
        Instant now
    ) {
        return new IncidentRecord(
            id,
            incidentId,
            source,
            fingerprint,
            service,
            target,
            severity,
            status,
            alert,
            triageGuidance,
            diagnosis,
            resolution,
            occurredAt,
            createdAt,
            now,
            closedAt,
            dedupCount,
            machineId,
            dshPiPermissionMode
        );
    }

    public IncidentRecord withTriageGuidance(
        Map<String, Object> guidance,
        Instant now
    ) {
        return new IncidentRecord(
            id,
            incidentId,
            source,
            fingerprint,
            service,
            target,
            severity,
            status,
            alert,
            guidance,
            aiDiagnosis,
            resolution,
            occurredAt,
            createdAt,
            now,
            closedAt,
            dedupCount,
            machineId,
            dshPiPermissionMode
        );
    }
}
