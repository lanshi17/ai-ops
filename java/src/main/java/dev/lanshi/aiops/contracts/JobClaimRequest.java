package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Request model for claiming a machine job.
 */
public record JobClaimRequest(
    @JsonProperty("worker_id") String workerId,
    @JsonProperty("lease_seconds") Integer leaseSeconds
) {

    public JobClaimRequest {
        workerId = ContractChecks.optionalTrimmed(workerId, "worker_id", 128);
        ContractChecks.checkRange(leaseSeconds, "lease_seconds", 10, 86400);
    }
}
