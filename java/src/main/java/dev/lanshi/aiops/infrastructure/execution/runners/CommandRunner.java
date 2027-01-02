package dev.lanshi.aiops.infrastructure.execution.runners;

import java.util.List;
import java.util.Map;
import java.nio.file.Path;

/**
 * Executes a fixed argv vector with a hard timeout. Implementations must not
 * invoke a shell.
 */
@FunctionalInterface
public interface CommandRunner {

    CommandResult run(List<String> argv, double timeoutSeconds);

    default CommandResult run(
        List<String> argv,
        double timeoutSeconds,
        Path workingDirectory
    ) {
        return run(argv, timeoutSeconds);
    }

    default CommandResult run(
        List<String> argv,
        double timeoutSeconds,
        Path workingDirectory,
        Map<String, String> environment
    ) {
        return run(argv, timeoutSeconds, workingDirectory);
    }
}
