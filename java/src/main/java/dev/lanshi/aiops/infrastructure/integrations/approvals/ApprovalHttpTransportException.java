package dev.lanshi.aiops.infrastructure.integrations.approvals;

/**
 * Unexpected HTTP transport failure; distinguishes timeouts for error codes.
 */
public final class ApprovalHttpTransportException extends RuntimeException {

    private final boolean timeout;

    public ApprovalHttpTransportException(
        boolean timeout,
        String message,
        Throwable cause
    ) {
        super(message, cause);
        this.timeout = timeout;
    }

    public boolean timeout() {
        return timeout;
    }
}
