package dev.lanshi.aiops.infrastructure.execution.manifest;

/**
 * Raised when a machine-local script manifest is unreadable or invalid.
 */
public final class ScriptManifestException extends RuntimeException {

    public ScriptManifestException(String message) {
        super(message);
    }

    public ScriptManifestException(String message, Throwable cause) {
        super(message, cause);
    }
}
