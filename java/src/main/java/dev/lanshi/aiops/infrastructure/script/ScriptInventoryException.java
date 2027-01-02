package dev.lanshi.aiops.infrastructure.script;

/**
 * Raised when an inventory scan cannot traverse a root.
 */
public final class ScriptInventoryException extends RuntimeException {

    public ScriptInventoryException(String message) {
        super(message);
    }

    public ScriptInventoryException(String message, Throwable cause) {
        super(message, cause);
    }
}
