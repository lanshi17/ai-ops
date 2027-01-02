package dev.lanshi.aiops.workers.monitoring;

/**
 * Monitoring command execution, timeout or payload processing failure.
 */
public final class MonitoringException extends RuntimeException {

    public MonitoringException(String message) {
        super(message);
    }

    public MonitoringException(String message, Throwable cause) {
        super(message, cause);
    }
}
