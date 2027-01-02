package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Request model for rejecting an incident action.
 */
public record RejectRequest(
    @JsonProperty("approval_id") String approvalId,
    @JsonProperty("operator") String operator,
    @JsonProperty("approved_by") String approvedBy,
    @JsonProperty("reason") String reason,
    @JsonProperty("approved_action") String approvedAction,
    @JsonProperty("approved_params_hash") String approvedParamsHash
) {

    public RejectRequest {
        approvalId = ContractChecks.requiredTrimmed(approvalId, "approval_id", 80);
        operator = ContractChecks.optionalRaw(operator, "operator", 128);
        approvedBy = ContractChecks.optionalRaw(approvedBy, "approved_by", 128);
        reason = ContractChecks.optionalRaw(reason, "reason", 1000);
        approvedAction = ContractChecks.optionalRaw(
            approvedAction,
            "approved_action",
            128
        );
        approvedParamsHash = ContractChecks.optionalRaw(
            approvedParamsHash,
            "approved_params_hash",
            100
        );
    }

    @JsonIgnore
    public String actor() {
        return ApproveRequest.actorOf(operator, approvedBy);
    }
}
