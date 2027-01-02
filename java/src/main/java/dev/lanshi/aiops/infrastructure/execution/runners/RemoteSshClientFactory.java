package dev.lanshi.aiops.infrastructure.execution.runners;

/**
 * Creates a connected SSH client for a machine definition, including its
 * configured port.
 */
@FunctionalInterface
public interface RemoteSshClientFactory {

    SshClient connect(
        String host,
        String username,
        String keyPath,
        int port
    );
}
