package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Request model for renewing a job lease.
 */
public record JobHeartbeatRequest(
    @JsonProperty("lease_token") String leaseToken,
    @JsonProperty("lease_seconds") Integer leaseSeconds
) {

    public JobHeartbeatRequest {
        leaseToken = ContractChecks.requiredTrimmedMin(
            leaseToken,
            "lease_token",
            8,
            256
        );
        ContractChecks.checkRange(leaseSeconds, "lease_seconds", 10, 86400);
    }
}
