package dev.lanshi.aiops.infrastructure.execution.runners;

import java.util.Map;

/**
 * Stable runner failure with an Action Wrapper error code, optional exit code
 * and redacted-safe details.
 */
public final class RunnerError extends RuntimeException {

    private final String code;
    private final Integer exitCode;
    private final Object details;

    public RunnerError(String code, String message) {
        this(code, message, null, null);
    }

    public RunnerError(
        String code,
        String message,
        Integer exitCode,
        Object details
    ) {
        super(message);
        this.code = code;
        this.exitCode = exitCode;
        this.details = details;
    }

    public String code() {
        return code;
    }

    public Integer exitCode() {
        return exitCode;
    }

    public Object details() {
        return details;
    }

    public Map<String, Object> detailsMap() {
        if (details instanceof Map<?, ?> map) {
            var result = new java.util.LinkedHashMap<String, Object>();
            map.forEach((key, value) ->
                result.put(String.valueOf(key), value)
            );
            return result;
        }
        return Map.of();
    }
}
