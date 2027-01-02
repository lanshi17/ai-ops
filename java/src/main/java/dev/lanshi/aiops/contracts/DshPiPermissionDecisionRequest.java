package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Request model for deciding a dsh-pi tool permission request.
 */
public record DshPiPermissionDecisionRequest(
    @JsonProperty("decision") String decision
) {

    public DshPiPermissionDecisionRequest {
        decision = ContractChecks.permissionDecision(decision);
    }
}
