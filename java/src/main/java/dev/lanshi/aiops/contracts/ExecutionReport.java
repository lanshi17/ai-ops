package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.Map;

/**
 * Report of an executed action.
 */
public record ExecutionReport(
    @JsonProperty("request_id") String requestId,
    @JsonProperty("action") String action,
    @JsonProperty("target") String target,
    @JsonProperty("success") Boolean success,
    @JsonProperty("exit_code") Integer exitCode,
    @JsonProperty("result") Map<String, Object> result,
    @JsonProperty("error") Object error,
    @JsonProperty("duration_ms") Integer durationMs,
    @JsonProperty("operator") String operator
) {

    public ExecutionReport {
        requestId = ContractChecks.requiredTrimmed(requestId, "request_id", 128);
        action = ContractChecks.requiredTrimmed(action, "action", 128);
        target = ContractChecks.requiredTrimmed(target, "target", 256);
        if (success == null) {
            throw new ValidationException("success", "Field required", "missing");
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
        operator = operator == null
            ? "system"
            : ContractChecks.requiredTrimmed(operator, "operator", 128);
    }
}
