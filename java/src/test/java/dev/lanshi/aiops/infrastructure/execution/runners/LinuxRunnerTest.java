package dev.lanshi.aiops.infrastructure.execution.runners;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

class LinuxRunnerTest {

    private static final class CommandTimeoutException
        extends RuntimeException {}

    @Test
    void localSuccessFailureTimeoutAndPolicy() {
        var calls = new ArrayList<Map.Entry<List<String>, Double>>();
        CommandRunner commandRunner = (argv, timeout) -> {
            calls.add(Map.entry(List.copyOf(argv), timeout));
            if (
                argv.size() >= 2
                    && argv.get(0).equals("systemctl")
                    && argv.get(1).equals("restart")
            ) {
                return new CommandResult(0, "restarted", "");
            }
            return new CommandResult(0, "active\n", "");
        };
        var runner = new LinuxRunner(Set.of("localhost"), commandRunner);
        var result = runner.restartService("localhost", "nginx", 12);
        assertThat(result)
            .containsEntry("exit_code", 0)
            .containsEntry("service", "nginx")
            .containsEntry("operation", "restart");
        assertThat(calls.getFirst().getKey()).containsExactly(
            "systemctl",
            "restart",
            "nginx"
        );
        assertThat(calls.getFirst().getValue()).isEqualTo(12.0);

        var status = runner.serviceStatus("localhost", "nginx");
        assertThat(status)
            .containsEntry("healthy", true)
            .containsEntry("state", "active");

        assertThatThrownBy(() ->
            runner.restartService("other-host", "nginx")
        )
            .isInstanceOfSatisfying(RunnerError.class, error ->
                assertThat(error.code()).isEqualTo(
                    "RUNNER_FORBIDDEN_TARGET"
                )
            );

        assertThatThrownBy(() ->
            runner.restartService("localhost", "nginx; rm -rf /")
        )
            .isInstanceOfSatisfying(RunnerError.class, error ->
                assertThat(error.code()).isEqualTo(
                    "RUNNER_INVALID_TARGET"
                )
            );

        var failingRunner = new LinuxRunner(
            Set.of("localhost"),
            (argv, timeout) -> new CommandResult(
                3,
                "",
                "unit not found"
            )
        );
        assertThatThrownBy(() ->
            failingRunner.restartService("localhost", "missing")
        )
            .isInstanceOfSatisfying(RunnerError.class, error -> {
                assertThat(error.code()).isEqualTo("RUNNER_COMMAND_FAILED");
                assertThat(error.exitCode()).isEqualTo(3);
                assertThat(error.detailsMap())
                    .containsEntry("stderr", "unit not found");
            });

        var inactiveRunner = new LinuxRunner(
            Set.of("localhost"),
            (argv, timeout) -> new CommandResult(
                3,
                "inactive\n",
                ""
            )
        );
        var inactive = inactiveRunner.serviceStatus(
            "localhost",
            "nginx"
        );
        assertThat(inactive)
            .containsEntry("healthy", false)
            .containsEntry("state", "inactive");

        var timedOutRunner = new LinuxRunner(
            Set.of("localhost"),
            (argv, timeout) -> {
                throw new CommandTimeoutException();
            }
        );
        assertThatThrownBy(() ->
            timedOutRunner.restartService("localhost", "nginx", 0.1)
        )
            .isInstanceOfSatisfying(RunnerError.class, error ->
                assertThat(error.code()).isEqualTo("RUNNER_TIMEOUT")
            );
    }

    @Test
    void sshPathUsesQuotedFixedCommandAndClosesClient() {
        var created = new ArrayList<String>();
        var commands = new ArrayList<Map.Entry<String, Double>>();
        var closed = new boolean[] {false};
        SshClientFactory factory = (host, username, keyPath) -> {
            created.add(host + "|" + username + "|" + keyPath);
            return new SshClient() {
                @Override
                public CommandResult execCommand(
                    String command,
                    double timeoutSeconds
                ) {
                    commands.add(
                        Map.entry(command, timeoutSeconds)
                    );
                    return new CommandResult(0, "ok", "");
                }

                @Override
                public void close() {
                    closed[0] = true;
                }
            };
        };
        var runner = new LinuxRunner(
            Set.of("bastion-host"),
            null,
            factory,
            "aiops",
            "/run/secrets/ssh-key-ref"
        );
        var result = runner.restartService(
            "bastion-host",
            "nginx.service",
            8
        );
        assertThat(result).containsEntry("exit_code", 0);
        assertThat(created).containsExactly(
            "bastion-host|aiops|/run/secrets/ssh-key-ref"
        );
        assertThat(commands).singleElement().satisfies(entry -> {
            assertThat(entry.getKey()).isEqualTo(
                "sudo systemctl restart nginx.service"
            );
            assertThat(entry.getValue()).isEqualTo(8.0);
        });
        assertThat(closed[0]).isTrue();
    }
}
