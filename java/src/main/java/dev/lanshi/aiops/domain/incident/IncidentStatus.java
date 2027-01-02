package dev.lanshi.aiops.domain.incident;

import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import java.util.Map;
import java.util.Set;

/**
 * Incident lifecycle state machine. The Incident API is the authority for these
 * transitions.
 */
public enum IncidentStatus {
    RECEIVED,
    REMEDIATING,
    VERIFYING,
    AI_ANALYZING,
    AWAITING_HUMAN,
    CLOSED,
    ESCALATED,
    FAILED,
    SUPPRESSED;

    private static final Set<IncidentStatus> TERMINAL = Set.of(CLOSED, SUPPRESSED);

    public boolean terminal() {
        return TERMINAL.contains(this);
    }

    public Set<IncidentStatus> allowedTransitions() {
        return switch (this) {
            case RECEIVED -> Set.of(REMEDIATING, AI_ANALYZING, CLOSED, SUPPRESSED, FAILED);
            case REMEDIATING ->
                Set.of(VERIFYING, AI_ANALYZING, CLOSED, FAILED, ESCALATED, SUPPRESSED);
            case VERIFYING -> Set.of(CLOSED, AI_ANALYZING, FAILED, ESCALATED);
            case AI_ANALYZING ->
                Set.of(AWAITING_HUMAN, REMEDIATING, CLOSED, FAILED, ESCALATED, SUPPRESSED);
            case AWAITING_HUMAN ->
                Set.of(REMEDIATING, AI_ANALYZING, ESCALATED, CLOSED, FAILED, SUPPRESSED);
            case CLOSED -> Set.of();
            case ESCALATED -> Set.of(CLOSED, REMEDIATING, AI_ANALYZING);
            case FAILED -> Set.of(REMEDIATING, AI_ANALYZING, ESCALATED, CLOSED);
            case SUPPRESSED -> Set.of();
        };
    }

    public static IncidentStatus fromWire(String value) {
        for (var status : values()) {
            if (status.name().equals(value)) {
                return status;
            }
        }
        throw new ApiError(ErrorCode.VALIDATION_ERROR, "Unknown incident status: " + value);
    }

    public static void validateTransition(IncidentStatus current, IncidentStatus target) {
        if (!current.allowedTransitions().contains(target)) {
            throw new ApiError(
                ErrorCode.INVALID_STATE_TRANSITION,
                "Cannot transition incident from " + current + " to " + target,
                Map.of("current", current.name(), "target", target.name())
            );
        }
    }
}
