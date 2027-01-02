package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Operator guidance supplied to the triage worker.
 */
public record TriageGuidanceRequest(
    @JsonProperty("request_id") String requestId,
    @JsonProperty("operator") String operator,
    @JsonProperty("guidance") String guidance
) {

    public TriageGuidanceRequest {
        requestId = ContractChecks.requiredTrimmed(requestId, "request_id", 128);
        operator = ContractChecks.optionalTrimmed(operator, "operator", 128);
        guidance = ContractChecks.guidance(guidance);
    }
}
