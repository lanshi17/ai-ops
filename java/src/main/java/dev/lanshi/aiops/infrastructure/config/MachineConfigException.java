package dev.lanshi.aiops.infrastructure.config;

/**
 * Raised when a deployment-side machine registry configuration is invalid.
 */
public final class MachineConfigException extends RuntimeException {

    public MachineConfigException(String message) {
        super(message);
    }

    public MachineConfigException(String message, Throwable cause) {
        super(message, cause);
    }
}
