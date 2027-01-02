package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Request model for binding a notification action to an approval.
 */
public record BindNotificationActionRequest(
    @JsonProperty("approval_id") String approvalId,
    @JsonProperty("notification_action_id") String notificationActionId
) {

    public BindNotificationActionRequest {
        approvalId = ContractChecks.requiredTrimmed(approvalId, "approval_id", 80);
        notificationActionId = ContractChecks.requiredTrimmed(
            notificationActionId,
            "notification_action_id",
            128
        );
    }
}
