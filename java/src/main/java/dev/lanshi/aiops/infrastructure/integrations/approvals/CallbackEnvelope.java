package dev.lanshi.aiops.infrastructure.integrations.approvals;

import java.time.Instant;

/**
 * Normalized signed approval callback from notification-hub or the platform.
 */
public record CallbackEnvelope(
    String actionId,
    String rawDecision,
    String decision,
    String operator,
    String incidentId,
    String approvedAction,
    String approvedParamsHash,
    Instant occurredAt,
    String source
) {}
