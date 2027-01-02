package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.time.Instant;
import java.util.Map;

/**
 * Request model for creating an approval request.
 */
public record ApprovalCreateRequest(
    @JsonProperty("approval_id") String approvalId,
    @JsonProperty("approved_action") String approvedAction,
    @JsonProperty("approved_params_hash") String approvedParamsHash,
    @JsonProperty("approved_params") Map<String, Object> approvedParams,
    @JsonProperty("expires_at") Instant expiresAt,
    @JsonProperty("action_kind") String actionKind
) {

    public ApprovalCreateRequest {
        approvalId = ContractChecks.optionalTrimmed(approvalId, "approval_id", 80);
        approvedAction = ContractChecks.requiredTrimmed(
            approvedAction,
            "approved_action",
            128
        );
        approvedParamsHash = ContractChecks.optionalRaw(
            approvedParamsHash,
            "approved_params_hash",
            100
        );
        approvedParams = ContractChecks.copyMapOrNull(approvedParams);
        actionKind = ContractChecks.actionKind(actionKind);
        ContractChecks.requireApprovalBinding(approvedParamsHash, approvedParams);
    }
}
