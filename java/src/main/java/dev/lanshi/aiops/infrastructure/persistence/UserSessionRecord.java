package dev.lanshi.aiops.infrastructure.persistence;

import java.time.Instant;

/**
 * Persistence snapshot of an administrator dashboard session row.
 */
public record UserSessionRecord(
    long id,
    String sessionId,
    String userId,
    String sessionHash,
    Instant createdAt,
    Instant expiresAt,
    Instant revokedAt
) {}
