package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.Map;

/**
 * Report of a post-action health check.
 */
public record HealthCheckReport(
    @JsonProperty("request_id") String requestId,
    @JsonProperty("action") String action,
    @JsonProperty("success") Boolean success,
    @JsonProperty("result") Map<String, Object> result,
    @JsonProperty("error") Object error,
    @JsonProperty("operator") String operator
) {

    public HealthCheckReport {
        requestId = ContractChecks.requiredTrimmed(requestId, "request_id", 128);
        action = ContractChecks.requiredTrimmed(action, "action", 128);
        if (success == null) {
            throw new ValidationException("success", "Field required", "missing");
        }
        result = ContractChecks.copyMapOrNull(result);
        if (result == null) {
            result = Map.of();
        }
        operator = operator == null
            ? "system"
            : ContractChecks.requiredTrimmed(operator, "operator", 128);
    }
}
