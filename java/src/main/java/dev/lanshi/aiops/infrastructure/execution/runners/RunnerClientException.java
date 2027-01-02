package dev.lanshi.aiops.infrastructure.execution.runners;

/**
 * Optional HTTP/client failure carrying a status code for runner error
 * classification.
 */
public class RunnerClientException extends RuntimeException {

    private final int statusCode;

    public RunnerClientException(int statusCode, String message) {
        super(message);
        this.statusCode = statusCode;
    }

    public RunnerClientException(
        int statusCode,
        String message,
        Throwable cause
    ) {
        super(message, cause);
        this.statusCode = statusCode;
    }

    public int statusCode() {
        return statusCode;
    }
}
