package dev.lanshi.aiops.workers.monitoring;

/**
 * Invalid monitoring collector configuration or upload failure.
 */
public final class MonitorConfigException extends RuntimeException {

    public MonitorConfigException(String message) {
        super(message);
    }

    public MonitorConfigException(String message, Throwable cause) {
        super(message, cause);
    }
}
