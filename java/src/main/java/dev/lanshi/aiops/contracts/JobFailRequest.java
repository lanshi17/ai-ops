package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.Map;

/**
 * Request model for failing a job lease.
 */
public record JobFailRequest(
    @JsonProperty("lease_token") String leaseToken,
    @JsonProperty("error") Object error,
    @JsonProperty("result") Map<String, Object> result,
    @JsonProperty("exit_code") Integer exitCode,
    @JsonProperty("duration_ms") Integer durationMs,
    @JsonProperty("log_summary") String logSummary
) {

    public JobFailRequest {
        leaseToken = ContractChecks.requiredTrimmedMin(
            leaseToken,
            "lease_token",
            8,
            256
        );
        if (error == null) {
            throw new ValidationException("error", "Field required", "missing");
        }
        if (!(error instanceof String) && !(error instanceof Map<?, ?>)) {
            throw new ValidationException(
                "error",
                "Input should be a valid dictionary or string",
                "union_tag_invalid"
            );
        }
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
