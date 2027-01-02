package dev.lanshi.aiops.infrastructure.persistence;

import java.time.Instant;
import java.util.Map;

/**
 * Persistence snapshot of a platform administration audit event.
 */
public record PlatformAuditEventRecord(
    long id,
    String actor,
    String actorRole,
    String action,
    String resourceType,
    String resourceId,
    Map<String, Object> details,
    String requestId,
    Instant createdAt
) {}
