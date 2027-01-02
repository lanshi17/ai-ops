package dev.lanshi.aiops.workers.machine;

/**
 * Invalid machine agent environment or CLI configuration.
 */
public final class AgentConfigException extends RuntimeException {

    public AgentConfigException(String message) {
        super(message);
    }
}
