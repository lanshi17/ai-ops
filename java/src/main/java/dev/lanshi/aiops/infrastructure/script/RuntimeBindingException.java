package dev.lanshi.aiops.infrastructure.script;

/**
 * Raised when runtime binding audit inputs are invalid.
 */
public final class RuntimeBindingException extends RuntimeException {

    public RuntimeBindingException(String message) {
        super(message);
    }
}
