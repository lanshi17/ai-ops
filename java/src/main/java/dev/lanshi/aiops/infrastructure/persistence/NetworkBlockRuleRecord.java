package dev.lanshi.aiops.infrastructure.persistence;

import java.time.Instant;

/**
 * Persistence snapshot of a network prevention block rule row.
 */
public record NetworkBlockRuleRecord(
    long id,
    String ruleId,
    String indicator,
    String indicatorType,
    String reason,
    String sourceEventId,
    String status,
    String createdBy,
    String approvedBy,
    Instant createdAt,
    Instant approvedAt,
    Instant expiresAt,
    String revokedBy,
    Instant revokedAt,
    Instant updatedAt
) {

    public NetworkBlockRuleRecord withApproved(String actor, Instant now) {
        return new NetworkBlockRuleRecord(
            id,
            ruleId,
            indicator,
            indicatorType,
            reason,
            sourceEventId,
            "active",
            createdBy,
            actor.length() > 128 ? actor.substring(0, 128) : actor,
            createdAt,
            now,
            expiresAt,
            revokedBy,
            revokedAt,
            now
        );
    }

    public NetworkBlockRuleRecord withRevoked(String actor, Instant now) {
        return new NetworkBlockRuleRecord(
            id,
            ruleId,
            indicator,
            indicatorType,
            reason,
            sourceEventId,
            "revoked",
            createdBy,
            approvedBy,
            createdAt,
            approvedAt,
            expiresAt,
            actor.length() > 128 ? actor.substring(0, 128) : actor,
            now,
            now
        );
    }
}
