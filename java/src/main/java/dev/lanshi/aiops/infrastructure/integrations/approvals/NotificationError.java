package dev.lanshi.aiops.infrastructure.integrations.approvals;

/**
 * Stable notification-hub error carrying code, message and optional status.
 */
public final class NotificationError extends RuntimeException {

    private final String code;
    private final Integer statusCode;

    public NotificationError(String code, String message) {
        this(code, message, null);
    }

    public NotificationError(
        String code,
        String message,
        Integer statusCode
    ) {
        super(message);
        this.code = code;
        this.statusCode = statusCode;
    }

    public String code() {
        return code;
    }

    public String message() {
        return getMessage();
    }

    public Integer statusCode() {
        return statusCode;
    }
}
