package dev.lanshi.aiops.infrastructure.execution.action_wrapper;

/**
 * Internal validation failure carrying the Action Wrapper error contract.
 */
final class ActionFailure extends RuntimeException {

    private final String code;
    private final int exitCode;
    private final Object details;

    ActionFailure(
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

    String code() {
        return code;
    }

    int exitCode() {
        return exitCode;
    }

    Object details() {
        return details;
    }
}
