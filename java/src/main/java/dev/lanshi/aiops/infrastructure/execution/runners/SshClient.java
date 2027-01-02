package dev.lanshi.aiops.infrastructure.execution.runners;

/**
 * Minimal remote command port used by LinuxRunner. Implementations must not
 * allow shell interpolation of user input; callers pass fixed, quoted commands.
 */
public interface SshClient extends AutoCloseable {

    CommandResult execCommand(String command, double timeoutSeconds);

    @Override
    void close();
}
