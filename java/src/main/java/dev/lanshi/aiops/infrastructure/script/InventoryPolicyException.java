package dev.lanshi.aiops.infrastructure.script;

/**
 * Raised when an inventory screening policy file is unreadable or invalid.
 */
public final class InventoryPolicyException extends RuntimeException {

    public InventoryPolicyException(String message) {
        super(message);
    }

    public InventoryPolicyException(String message, Throwable cause) {
        super(message, cause);
    }
}
