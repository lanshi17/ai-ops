package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.time.Instant;
import java.util.Map;

/**
 * Request model for explicit incident state transitions.
 */
public record TransitionRequest(
    @JsonProperty("target_status") String targetStatus,
    @JsonProperty("operator") String operator,
    @JsonProperty("request_id") String requestId,
    @JsonProperty("details") Map<String, Object> details,
    @JsonProperty("event_type") String eventType,
    @JsonProperty("approval_id") String approvalId,
    @JsonProperty("proposed_action") String proposedAction,
    @JsonProperty("approved_params_hash") String approvedParamsHash,
    @JsonProperty("approved_params") Map<String, Object> approvedParams,
    @JsonProperty("approval_expires_at") Instant approvalExpiresAt,
    @JsonProperty("reason") String reason
) {

    public TransitionRequest {
        if (targetStatus == null) {
            throw new ValidationException(
                "target_status",
                "Field required",
                "missing"
            );
        }
        targetStatus = ContractChecks.requiredTrimmed(
            targetStatus,
            "target_status",
            Integer.MAX_VALUE
        ).toUpperCase();
        operator = operator == null
            ? "system"
            : ContractChecks.requiredTrimmed(operator, "operator", 128);
        requestId = ContractChecks.optionalTrimmed(requestId, "request_id", 128);
        details = ContractChecks.copyMapOrNull(details);
        if (details == null) {
            details = Map.of();
        }
        eventType = ContractChecks.optionalTrimmed(eventType, "event_type", 80);
        approvalId = ContractChecks.optionalTrimmed(approvalId, "approval_id", 80);
        proposedAction = ContractChecks.optionalTrimmed(
            proposedAction,
            "proposed_action",
            128
        );
        approvedParamsHash = ContractChecks.optionalTrimmed(
            approvedParamsHash,
            "approved_params_hash",
            100
        );
        approvedParams = ContractChecks.copyMapOrNull(approvedParams);
        reason = ContractChecks.optionalRaw(reason, "reason", 1000);
    }
}
