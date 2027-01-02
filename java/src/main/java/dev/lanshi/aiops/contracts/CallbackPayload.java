package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.time.Instant;

/**
 * Direct signed callback payload (CONTRACT-APPROVAL-CALLBACK v1).
 */
public record CallbackPayload(
    @JsonProperty("incident_id") String incidentId,
    @JsonProperty("action_id") String actionId,
    @JsonProperty("decision") String decision,
    @JsonProperty("approved_action") String approvedAction,
    @JsonProperty("approved_params_hash") String approvedParamsHash,
    @JsonProperty("operator") String operator,
    @JsonProperty("occurred_at") Instant occurredAt
) {

    public CallbackPayload {
        incidentId = ContractChecks.requiredTrimmed(incidentId, "incident_id", 64);
        actionId = ContractChecks.requiredTrimmed(actionId, "action_id", 128);
        decision = ContractChecks.requiredTrimmed(
            decision,
            "decision",
            32
        ).toLowerCase();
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
        operator = ContractChecks.optionalRaw(operator, "operator", 128);
    }
}
