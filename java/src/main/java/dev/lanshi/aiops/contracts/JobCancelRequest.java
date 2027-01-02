package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Request model for cancelling a job.
 */
public record JobCancelRequest(
    @JsonProperty("reason") String reason
) {

    public JobCancelRequest {
        reason = ContractChecks.optionalRaw(reason, "reason", 1000);
    }
}
