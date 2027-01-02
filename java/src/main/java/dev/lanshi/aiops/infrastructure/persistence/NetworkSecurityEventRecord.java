package dev.lanshi.aiops.infrastructure.persistence;

import java.time.Instant;
import java.util.Map;

/**
 * Persistence snapshot of a network security event row.
 */
public record NetworkSecurityEventRecord(
    long id,
    String eventId,
    String externalId,
    String fingerprint,
    String source,
    String sensor,
    String eventType,
    String severity,
    String status,
    String action,
    String srcIp,
    String dstIp,
    Integer dstPort,
    String protocol,
    String ruleId,
    String machineId,
    String target,
    Map<String, Object> details,
    Instant occurredAt,
    Instant firstSeenAt,
    Instant lastSeenAt,
    int occurrences,
    String incidentId,
    String statusNote,
    String createdBy,
    String acknowledgedBy,
    Instant acknowledgedAt,
    Instant closedAt,
    Instant createdAt,
    Instant updatedAt
) {

    public NetworkSecurityEventRecord withAggregation(
        int newOccurrences,
        Instant newLastSeenAt,
        String newMachineId,
        String newSeverity,
        Instant newUpdatedAt
    ) {
        return new NetworkSecurityEventRecord(
            id,
            eventId,
            externalId,
            fingerprint,
            source,
            sensor,
            eventType,
            newSeverity,
            status,
            action,
            srcIp,
            dstIp,
            dstPort,
            protocol,
            ruleId,
            newMachineId,
            target,
            details,
            occurredAt,
            firstSeenAt,
            newLastSeenAt,
            newOccurrences,
            incidentId,
            statusNote,
            createdBy,
            acknowledgedBy,
            acknowledgedAt,
            closedAt,
            createdAt,
            newUpdatedAt
        );
    }

    public NetworkSecurityEventRecord withStatus(
        String newStatus,
        String newNote,
        Instant now,
        String actor,
        boolean acknowledged,
        boolean closed
    ) {
        return new NetworkSecurityEventRecord(
            id,
            eventId,
            externalId,
            fingerprint,
            source,
            sensor,
            eventType,
            severity,
            newStatus,
            action,
            srcIp,
            dstIp,
            dstPort,
            protocol,
            ruleId,
            machineId,
            target,
            details,
            occurredAt,
            firstSeenAt,
            lastSeenAt,
            occurrences,
            incidentId,
            newNote != null ? newNote : statusNote,
            createdBy,
            acknowledged ? actor : acknowledgedBy,
            acknowledged ? now : acknowledgedAt,
            closed ? now : closedAt,
            createdAt,
            now
        );
    }

    public NetworkSecurityEventRecord withIncident(String newIncidentId, Instant now) {
        return new NetworkSecurityEventRecord(
            id,
            eventId,
            externalId,
            fingerprint,
            source,
            sensor,
            eventType,
            severity,
            status,
            action,
            srcIp,
            dstIp,
            dstPort,
            protocol,
            ruleId,
            machineId,
            target,
            details,
            occurredAt,
            firstSeenAt,
            lastSeenAt,
            occurrences,
            newIncidentId,
            statusNote,
            createdBy,
            acknowledgedBy,
            acknowledgedAt,
            closedAt,
            createdAt,
            now
        );
    }
}
