package dev.lanshi.aiops.infrastructure.integrations.ai;

/**
 * Unexpected HTTP transport failure; distinguishes timeouts for retry policy.
 */
public final class OpenClawTransportException extends RuntimeException {

    private final boolean timeout;

    public OpenClawTransportException(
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
