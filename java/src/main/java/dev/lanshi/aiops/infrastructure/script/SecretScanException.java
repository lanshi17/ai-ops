package dev.lanshi.aiops.infrastructure.script;

/**
 * Raised when secret scanner inputs are invalid.
 */
public final class SecretScanException extends RuntimeException {

    public SecretScanException(String message) {
        super(message);
    }
}
