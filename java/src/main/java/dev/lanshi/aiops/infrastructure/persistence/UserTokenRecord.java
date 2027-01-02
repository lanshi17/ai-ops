package dev.lanshi.aiops.infrastructure.persistence;

import java.time.Instant;

/**
 * Persistence snapshot of an API token row (hash only, never plaintext).
 */
public record UserTokenRecord(
    long id,
    String tokenId,
    String userId,
    String label,
    String tokenHash,
    String tokenPrefix,
    Instant createdAt,
    Instant expiresAt,
    Instant revokedAt,
    Instant lastUsedAt
) {

    public UserTokenRecord withRevoked(Instant when) {
        return new UserTokenRecord(
            id,
            tokenId,
            userId,
            label,
            tokenHash,
            tokenPrefix,
            createdAt,
            expiresAt,
            when,
            lastUsedAt
        );
    }

    public UserTokenRecord withLastUsed(Instant when) {
        return new UserTokenRecord(
            id,
            tokenId,
            userId,
            label,
            tokenHash,
            tokenPrefix,
            createdAt,
            expiresAt,
            revokedAt,
            when
        );
    }
}
