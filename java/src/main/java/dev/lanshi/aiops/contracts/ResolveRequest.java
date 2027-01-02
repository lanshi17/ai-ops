package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Request model for resolving an incident.
 */
public record ResolveRequest(
    @JsonProperty("request_id") String requestId,
    @JsonProperty("operator") String operator,
    @JsonProperty("resolution") Object resolution,
    @JsonProperty("health_check") Object healthCheck,
    @JsonProperty("manual_close") Boolean manualClose,
    @JsonProperty("note") String note
) {

    public ResolveRequest {
        requestId = ContractChecks.requiredTrimmed(requestId, "request_id", 128);
        operator = ContractChecks.optionalTrimmed(operator, "operator", 128);
        manualClose = manualClose == null ? Boolean.FALSE : manualClose;
        note = ContractChecks.optionalRaw(note, "note", 2000);
    }
}
