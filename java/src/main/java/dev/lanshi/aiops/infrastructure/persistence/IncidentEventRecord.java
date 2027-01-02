package dev.lanshi.aiops.infrastructure.persistence;

import java.time.Instant;

/**
 * Persistence snapshot of an incident timeline event.
 */
public record IncidentEventRecord(
    long id,
    String incidentId,
    String eventType,
    String stage,
    Object input,
    Object output,
    String operator,
    String requestId,
    Instant createdAt
) {}
