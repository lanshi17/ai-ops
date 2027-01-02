package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.Map;
import java.util.Set;

/**
 * Request model for appending a job log entry.
 */
public record JobLogCreate(
    @JsonProperty("lease_token") String leaseToken,
    @JsonProperty("level") String level,
    @JsonProperty("message") String message,
    @JsonProperty("data") Map<String, Object> data
) {

    private static final Set<String> LEVELS = Set.of("info", "warning", "error");

    public JobLogCreate {
        leaseToken = ContractChecks.requiredTrimmedMin(
            leaseToken,
            "lease_token",
            8,
            256
        );
        level = ContractChecks.literal(
            level,
            "level",
            LEVELS,
            "info",
            "Input should be 'info', 'warning' or 'error'"
        );
        message = ContractChecks.requiredTrimmed(message, "message", 2000);
        data = ContractChecks.jsonMap(
            data,
            "data",
            16384,
            "data must not exceed 16 KiB"
        );
    }
}
