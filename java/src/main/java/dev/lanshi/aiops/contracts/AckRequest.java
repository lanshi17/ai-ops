package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Request model for acknowledging an incident.
 */
public record AckRequest(
    @JsonProperty("request_id") String requestId,
    @JsonProperty("operator") String operator,
    @JsonProperty("note") String note
) {

    public AckRequest {
        requestId = ContractChecks.requiredTrimmed(requestId, "request_id", 128);
        operator = ContractChecks.optionalTrimmed(operator, "operator", 128);
        note = ContractChecks.optionalRaw(note, "note", 1000);
    }
}
