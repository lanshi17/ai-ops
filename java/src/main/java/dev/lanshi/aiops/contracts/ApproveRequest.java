package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.time.Instant;
import java.util.Map;

/**
 * Request model for approving an incident action.
 */
public record ApproveRequest(
    @JsonProperty("approval_id") String approvalId,
    @JsonProperty("approved_action") String approvedAction,
    @JsonProperty("approved_params_hash") String approvedParamsHash,
    @JsonProperty("approved_params") Map<String, Object> approvedParams,
    @JsonProperty("operator") String operator,
    @JsonProperty("approved_by") String approvedBy,
    @JsonProperty("expires_at") Instant expiresAt,
    @JsonProperty("reason") String reason
) {

    public ApproveRequest {
        approvalId = ContractChecks.requiredTrimmed(approvalId, "approval_id", 80);
        approvedAction = ContractChecks.requiredTrimmed(approvedAction, "approved_action", 128);
        approvedParamsHash = ContractChecks.optionalRaw(
            approvedParamsHash,
            "approved_params_hash",
            100
        );
        approvedParams = ContractChecks.copyMapOrNull(approvedParams);
        operator = ContractChecks.optionalRaw(operator, "operator", 128);
        approvedBy = ContractChecks.optionalRaw(approvedBy, "approved_by", 128);
        reason = ContractChecks.optionalRaw(reason, "reason", 1000);
        ContractChecks.requireApprovalBinding(approvedParamsHash, approvedParams);
    }

    @JsonIgnore
    public String actor() {
        return actorOf(operator, approvedBy);
    }

    static String actorOf(String operator, String approvedBy) {
        String selected;
        if (operator != null && !operator.isEmpty()) {
            selected = operator;
        } else if (approvedBy != null && !approvedBy.isEmpty()) {
            selected = approvedBy;
        } else {
            selected = "";
        }
        return selected.strip();
    }
}
