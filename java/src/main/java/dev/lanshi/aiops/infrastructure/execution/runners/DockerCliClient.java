package dev.lanshi.aiops.infrastructure.execution.runners;

import java.util.List;
import java.util.Locale;

/**
 * Docker port adapter backed by fixed-argv Docker CLI invocations. This avoids
 * a heavyweight SDK dependency while preserving the runner's allowlist and
 * redaction contracts.
 */
public final class DockerCliClient implements DockerClient {

    private static final double COMMAND_TIMEOUT_SECONDS = 30.0;

    private final CommandRunner commandRunner;

    public DockerCliClient() {
        this(new ProcessCommandRunner());
    }

    public DockerCliClient(CommandRunner commandRunner) {
        this.commandRunner = commandRunner;
    }

    @Override
    public DockerContainer getContainer(String name) {
        return new CliContainer(name, commandRunner);
    }

    private static final class CliContainer implements DockerContainer {

        private final String name;
        private final CommandRunner commandRunner;

        private CliContainer(String name, CommandRunner commandRunner) {
            this.name = name;
            this.commandRunner = commandRunner;
        }

        @Override
        public String id() {
            return inspect("{{.Id}}");
        }

        @Override
        public String status() {
            return inspect("{{.State.Status}}");
        }

        @Override
        public String restart(int timeoutSeconds) {
            var result = run(
                List.of(
                    "docker",
                    "restart",
                    "-t",
                    String.valueOf(timeoutSeconds),
                    name
                )
            );
            requireSuccess(result);
            return result.stdout().strip();
        }

        @Override
        public String logs(int tail) {
            var result = run(
                List.of(
                    "docker",
                    "logs",
                    "--tail",
                    String.valueOf(tail),
                    name
                )
            );
            requireSuccess(result);
            return result.stdout() + result.stderr();
        }

        private String inspect(String format) {
            var result = run(
                List.of(
                    "docker",
                    "inspect",
                    "--format",
                    format,
                    name
                )
            );
            requireSuccess(result);
            return result.stdout().strip();
        }

        private CommandResult run(List<String> argv) {
            return commandRunner.run(argv, COMMAND_TIMEOUT_SECONDS);
        }

        private static void requireSuccess(CommandResult result) {
            if (result.exitCode() == 0) {
                return;
            }
            var text = (
                result.stderr() + "\n" + result.stdout()
            ).toLowerCase(Locale.ROOT);
            if (
                text.contains("no such container")
                    || text.contains("not found")
            ) {
                throw new RunnerClientException(
                    404,
                    "Docker container not found"
                );
            }
            if (text.contains("permission denied")) {
                throw new RunnerClientException(
                    403,
                    "Docker permission denied"
                );
            }
            if (
                text.contains("cannot connect")
                    || text.contains("is the docker daemon running")
                    || text.contains("connection refused")
            ) {
                throw new RunnerError(
                    "RUNNER_UNAVAILABLE",
                    "Docker daemon unavailable"
                );
            }
            throw new RunnerClientException(
                500,
                "Docker operation failed"
            );
        }
    }
}
