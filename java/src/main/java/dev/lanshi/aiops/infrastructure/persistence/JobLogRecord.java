package dev.lanshi.aiops.infrastructure.persistence;

import java.time.Instant;
import java.util.Map;

/**
 * Persistence snapshot of a job log row.
 */
public record JobLogRecord(
    long id,
    String jobId,
    String incidentId,
    String level,
    String message,
    Map<String, Object> data,
    Instant createdAt
) {}
