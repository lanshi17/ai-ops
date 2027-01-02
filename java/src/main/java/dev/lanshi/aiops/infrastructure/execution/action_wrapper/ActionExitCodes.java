package dev.lanshi.aiops.infrastructure.execution.action_wrapper;

/**
 * Stable Action Wrapper process/contract exit codes.
 */
public final class ActionExitCodes {

    public static final int OK = 0;
    public static final int VALIDATION = 2;
    public static final int UNKNOWN_ACTION = 3;
    public static final int FORBIDDEN_TARGET = 4;
    public static final int TIMEOUT = 5;
    public static final int EXECUTION_FAILED = 6;
    public static final int IDEMPOTENCY = 7;
    public static final int CANCELLED = 8;

    private ActionExitCodes() {}
}
