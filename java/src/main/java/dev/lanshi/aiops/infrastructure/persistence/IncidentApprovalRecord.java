package dev.lanshi.aiops.infrastructure.persistence;

import java.time.Instant;
import java.util.Map;

/**
 * Persistence snapshot of an incident approval.
 */
public record IncidentApprovalRecord(
    long id,
    String approvalId,
    String incidentId,
    String actionKind,
    String approvedAction,
    String approvedParamsHash,
    Map<String, Object> approvedParams,
    String approvedBy,
    String decision,
    Instant expiresAt,
    Instant createdAt,
    Instant decidedAt,
    String reason,
    String notificationActionId,
    Instant remindedAt
) {

    public IncidentApprovalRecord withBinding(
        String hash,
        Map<String, Object> params
    ) {
        return new IncidentApprovalRecord(
            id,
            approvalId,
            incidentId,
            actionKind,
            approvedAction,
            hash,
            params,
            approvedBy,
            decision,
            expiresAt,
            createdAt,
            decidedAt,
            reason,
            notificationActionId,
            remindedAt
        );
    }

    public IncidentApprovalRecord withNotificationAction(String actionId) {
        return new IncidentApprovalRecord(
            id,
            approvalId,
            incidentId,
            actionKind,
            approvedAction,
            approvedParamsHash,
            approvedParams,
            approvedBy,
            decision,
            expiresAt,
            createdAt,
            decidedAt,
            reason,
            actionId,
            remindedAt
        );
    }

    public IncidentApprovalRecord withDecision(
        String newDecision,
        String newApprovedBy,
        Instant newDecidedAt,
        String newReason,
        String hash,
        Map<String, Object> params
    ) {
        return new IncidentApprovalRecord(
            id,
            approvalId,
            incidentId,
            actionKind,
            approvedAction,
            hash,
            params,
            newApprovedBy,
            newDecision,
            expiresAt,
            createdAt,
            newDecidedAt,
            newReason,
            notificationActionId,
            remindedAt
        );
    }
}
