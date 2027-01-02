package dev.lanshi.aiops.infrastructure.execution.runners;

/**
 * Creates a connected SSH client for one command operation.
 */
@FunctionalInterface
public interface SshClientFactory {

    SshClient connect(
        String host,
        String username,
        String keyPath
    );
}
