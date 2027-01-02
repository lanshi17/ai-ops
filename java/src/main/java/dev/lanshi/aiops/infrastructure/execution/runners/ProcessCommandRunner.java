package dev.lanshi.aiops.infrastructure.execution.runners;

import java.io.FileNotFoundException;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Safe local process runner using ProcessBuilder with separated argv tokens,
 * virtual-thread stream readers and explicit timeout/termination.
 */
public final class ProcessCommandRunner implements CommandRunner {

    @Override
    public CommandResult run(List<String> argv, double timeoutSeconds) {
        return run(argv, timeoutSeconds, null, null);
    }

    @Override
    public CommandResult run(
        List<String> argv,
        double timeoutSeconds,
        Path workingDirectory
    ) {
        return run(argv, timeoutSeconds, workingDirectory, null);
    }

    @Override
    public CommandResult run(
        List<String> argv,
        double timeoutSeconds,
        Path workingDirectory,
        Map<String, String> environment
    ) {
        if (argv == null || argv.isEmpty()) {
            throw new RunnerError(
                "RUNNER_COMMAND_FAILED",
                "Command argv must not be empty"
            );
        }
        if (timeoutSeconds <= 0) {
            throw new RunnerError("RUNNER_TIMEOUT", "Command timed out");
        }
        Process process;
        try {
            var builder = new ProcessBuilder(argv);
            if (workingDirectory != null) {
                builder.directory(workingDirectory.toFile());
            }
            if (environment != null) {
                var childEnvironment = builder.environment();
                childEnvironment.clear();
                childEnvironment.putAll(environment);
            }
            process = builder.start();
        } catch (FileNotFoundException exception) {
            throw new RunnerError(
                "RUNNER_UNAVAILABLE",
                "Command unavailable"
            );
        } catch (IOException exception) {
            throw new RunnerError(
                "RUNNER_UNAVAILABLE",
                "Command could not be started"
            );
        }
        try {
            try {
                process.getOutputStream().close();
            } catch (IOException ignored) {
                // The child owns no stdin; a close failure must not mask the
                // command result.
            }
            try (
                var executor = Executors.newVirtualThreadPerTaskExecutor()
            ) {
                var stdout = executor.submit(() ->
                    process.getInputStream().readAllBytes()
                );
                var stderr = executor.submit(() ->
                    process.getErrorStream().readAllBytes()
                );
                boolean finished;
                try {
                    finished = process.waitFor(
                        nanos(timeoutSeconds),
                        TimeUnit.NANOSECONDS
                    );
                } catch (InterruptedException exception) {
                    Thread.currentThread().interrupt();
                    process.destroyForcibly();
                    throw new RunnerError(
                        "RUNNER_COMMAND_FAILED",
                        "Command interrupted"
                    );
                }
                if (!finished) {
                    process.destroyForcibly();
                    closeQuietly(process);
                    throw new RunnerError("RUNNER_TIMEOUT", "Command timed out");
                }
                int exitCode = process.exitValue();
                return new CommandResult(
                    exitCode,
                    decode(stdout),
                    decode(stderr)
                );
            }
        } finally {
            if (process.isAlive()) {
                process.destroyForcibly();
            }
            closeQuietly(process);
        }
    }

    private static long nanos(double seconds) {
        return Math.max(
            1L,
            (long) Math.ceil(seconds * 1_000_000_000.0)
        );
    }

    private static String decode(
        java.util.concurrent.Future<byte[]> future
    ) {
        try {
            return new String(
                future.get(),
                StandardCharsets.UTF_8
            );
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            throw new RunnerError(
                "RUNNER_COMMAND_FAILED",
                "Command interrupted"
            );
        } catch (ExecutionException exception) {
            throw new RunnerError(
                "RUNNER_COMMAND_FAILED",
                "Command output unavailable"
            );
        }
    }

    private static void closeQuietly(Process process) {
        try {
            process.getInputStream().close();
        } catch (IOException ignored) {
            // Best-effort cleanup only.
        }
        try {
            process.getErrorStream().close();
        } catch (IOException ignored) {
            // Best-effort cleanup only.
        }
        try {
            process.getOutputStream().close();
        } catch (IOException ignored) {
            // Best-effort cleanup only.
        }
    }
}
