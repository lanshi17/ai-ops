package dev.lanshi.aiops.infrastructure.persistence;

import java.time.Instant;
import java.util.Map;

/**
 * Persistence snapshot of an idempotency response record.
 */
public record IdempotencyRecord(
    String key,
    String scope,
    String requestHash,
    int statusCode,
    Map<String, Object> responseJson,
    Instant createdAt
) {}
