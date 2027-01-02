package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.Map;

/**
 * Request model for completing a job lease.
 */
public record JobCompleteRequest(
    @JsonProperty("lease_token") String leaseToken,
    @JsonProperty("result") Map<String, Object> result,
    @JsonProperty("exit_code") Integer exitCode,
    @JsonProperty("duration_ms") Integer durationMs,
    @JsonProperty("log_summary") String logSummary
) {

    public JobCompleteRequest {
        leaseToken = ContractChecks.requiredTrimmedMin(
            leaseToken,
            "lease_token",
            8,
            256
        );
        result = ContractChecks.copyMapOrNull(result);
        if (result == null) {
            result = Map.of();
        }
        if (durationMs != null && durationMs < 0) {
            throw new ValidationException(
                "duration_ms",
                "Input should be greater than or equal to 0",
                "greater_than_equal"
            );
        }
        logSummary = ContractChecks.logSummary(logSummary);
    }
}
