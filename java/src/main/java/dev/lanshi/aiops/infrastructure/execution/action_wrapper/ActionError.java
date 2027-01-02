package dev.lanshi.aiops.infrastructure.execution.action_wrapper;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Explicit execution failure raised by Action handlers and script executors.
 */
public final class ActionError extends RuntimeException {

    private final String code;
    private final int exitCode;
    private final Object details;

    public ActionError(String code, String message) {
        this(code, message, ActionExitCodes.EXECUTION_FAILED, null);
    }

    public ActionError(
        String code,
        String message,
        int exitCode,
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

    public String message() {
        return getMessage();
    }

    public int exitCode() {
        return exitCode;
    }

    public Object details() {
        return details;
    }

    public Map<String, Object> detailsMap() {
        if (details instanceof Map<?, ?> map) {
            var result = new LinkedHashMap<String, Object>();
            map.forEach((key, value) ->
                result.put(String.valueOf(key), value)
            );
            return result;
        }
        return Map.of();
    }
}
