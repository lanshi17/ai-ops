package dev.lanshi.aiops.infrastructure.execution.action_wrapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.lanshi.aiops.infrastructure.config.MachineDefinition;
import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.execution.runners.CommandResult;
import dev.lanshi.aiops.infrastructure.execution.runners.RemoteSshClientFactory;
import dev.lanshi.aiops.infrastructure.execution.runners.SshClient;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class RemoteScriptExecutorTest {

    private static final class CommandTimeoutException
        extends RuntimeException {}

    private static final class FakeSshClient implements SshClient {

        private final String digest;
        private final boolean missing;
        private final int execExitCode;
        private final List<Map.Entry<String, Double>> commands =
            new ArrayList<>();
        private boolean closed;

        FakeSshClient(String digest) {
            this(digest, false, 0);
        }

        FakeSshClient(
            String digest,
            boolean missing,
            int execExitCode
        ) {
            this.digest = digest;
            this.missing = missing;
            this.execExitCode = execExitCode;
        }

        @Override
        public CommandResult execCommand(
            String command,
            double timeoutSeconds
        ) {
            commands.add(Map.entry(command, timeoutSeconds));
            if (command.startsWith("sha256sum -- ")) {
                return new CommandResult(
                    0,
                    digest + "  /opt/aiops/echo.sh\n",
                    ""
                );
            }
            if (command.startsWith("test -f -- ")) {
                return new CommandResult(missing ? 1 : 0, "", "");
            }
            if (command.startsWith("cd -- ")) {
                return new CommandResult(
                    execExitCode,
                    execExitCode == 0 ? "remote ok\n" : "",
                    execExitCode == 0 ? "" : "remote failed\n"
                );
            }
            throw new AssertionError(
                "unexpected remote command: " + command
            );
        }

        @Override
        public void close() {
            closed = true;
        }
    }

    private static MachineDefinition machine(String sshKeyEnv) {
        return new MachineDefinition(
            "host-a",
            "host-a",
            "host-a.example.invalid",
            "ssh",
            "production",
            List.of(),
            List.of("prod-a"),
            true,
            null,
            "ops",
            2222,
            sshKeyEnv,
            null,
            null
        );
    }

    private static Settings settings() {
        return Settings.fromEnv(Map.of("AIOPS_SSH_USER", "from-env"));
    }

    @Test
    void runsRemoteScriptWithQuotedFixedArgvAndIntegrity()
        throws Exception {
        var digest = "b".repeat(64);
        var client = new FakeSshClient(digest);
        var calls = new ArrayList<String>();
        RemoteSshClientFactory factory = (
            host,
            username,
            keyPath,
            port
        ) -> {
            calls.add(host + "|" + username + "|" + keyPath + "|" + port);
            return client;
        };
        var environment = Map.of(
            "AIOPS_HOST_A_KEY",
            "/run/testing/host-a-key"
        );
        var executor = new RemoteScriptExecutor(
            machine("AIOPS_HOST_A_KEY"),
            settings(),
            factory,
            environment
        );
        var message = "hello world;$(id)";
        var result = executor.run(
            Path.of("/opt/aiops/echo.sh"),
            List.of(message),
            5.0,
            digest
        );
        assertThat(result)
            .containsEntry("script", "echo.sh")
            .containsEntry("stdout_summary", "remote ok\n");
        assertThat(calls).containsExactly(
            "host-a.example.invalid|ops|/run/testing/host-a-key|2222"
        );
        assertThat(client.commands).containsExactly(
            Map.entry(
                "sha256sum -- /opt/aiops/echo.sh",
                5.0
            ),
            Map.entry(
                "cd -- /opt && bash /opt/aiops/echo.sh '"
                    + message + "'",
                5.0
            )
        );
        assertThat(client.closed).isTrue();
    }

    @Test
    void integrityMismatchMissingFileAndFailuresMapToActionErrors()
        throws Exception {
        var mismatchedClient = new FakeSshClient("c".repeat(64));
        var mismatched = new RemoteScriptExecutor(
            machine(null),
            settings(),
            (host, user, key, port) -> mismatchedClient,
            Map.of()
        );
        assertThatThrownBy(() ->
            mismatched.run(
                Path.of("/opt/aiops/echo.sh"),
                List.of("mismatch"),
                5.0,
                "b".repeat(64)
            )
        )
            .isInstanceOfSatisfying(ActionError.class, error -> {
                assertThat(error.code()).isEqualTo(
                    "SCRIPT_INTEGRITY_ERROR"
                );
                assertThat(error.exitCode()).isEqualTo(6);
            });
        assertThat(mismatchedClient.commands).hasSize(1);
        assertThat(mismatchedClient.closed).isTrue();

        var missingClient = new FakeSshClient(
            "b".repeat(64),
            true,
            0
        );
        var missing = new RemoteScriptExecutor(
            machine(null),
            settings(),
            (host, user, key, port) -> missingClient,
            Map.of()
        );
        assertThatThrownBy(() ->
            missing.run(
                Path.of("/opt/aiops/missing.sh"),
                List.of(),
                5.0,
                null
            )
        )
            .isInstanceOfSatisfying(ActionError.class, error -> {
                assertThat(error.code()).isEqualTo("EXECUTION_FAILED");
                assertThat(error.message()).contains(
                    "Registered script is missing"
                );
                assertThat(error.detailsMap())
                    .containsEntry("script", "missing.sh");
            });
        assertThat(missingClient.commands).singleElement()
            .satisfies(entry ->
                assertThat(entry.getKey()).isEqualTo(
                    "test -f -- /opt/aiops/missing.sh"
                )
            );
        assertThat(missingClient.closed).isTrue();

        var failingClient = new FakeSshClient(
            "b".repeat(64),
            false,
            7
        );
        var failing = new RemoteScriptExecutor(
            machine(null),
            settings(),
            (host, user, key, port) -> failingClient,
            Map.of()
        );
        assertThatThrownBy(() ->
            failing.run(
                Path.of("/opt/aiops/echo.sh"),
                List.of(),
                5.0,
                "b".repeat(64)
            )
        )
            .isInstanceOfSatisfying(ActionError.class, error -> {
                assertThat(error.code()).isEqualTo("SCRIPT_FAILED");
                assertThat(error.exitCode()).isEqualTo(6);
                assertThat(error.detailsMap())
                    .containsEntry("exit_code", 7)
                    .containsEntry("stderr_summary", "remote failed\n");
            });
    }

    @Test
    void missingKeyEnvironmentNoDependencyAndTimeouts() {
        var missingKey = new RemoteScriptExecutor(
            machine("MISSING_KEY"),
            settings(),
            (host, user, key, port) -> new FakeSshClient("b".repeat(64)),
            Map.of()
        );
        assertThatThrownBy(() ->
            missingKey.run(
                Path.of("/opt/aiops/echo.sh"),
                List.of(),
                1.0,
                null
            )
        )
            .isInstanceOfSatisfying(ActionError.class, error -> {
                assertThat(error.code()).isEqualTo("EXECUTION_FAILED");
                assertThat(error.detailsMap())
                    .containsEntry("ssh_key_env", "MISSING_KEY");
            });

        var noFactory = new RemoteScriptExecutor(
            machine(null),
            settings(),
            null,
            Map.of()
        );
        assertThatThrownBy(() ->
            noFactory.run(
                Path.of("/opt/aiops/echo.sh"),
                List.of(),
                1.0,
                null
            )
        )
            .isInstanceOfSatisfying(ActionError.class, error -> {
                assertThat(error.code()).isEqualTo("EXECUTION_FAILED");
                assertThat(error.getMessage()).contains(
                    "SSH runner dependency is not installed"
                );
            });

        var timeoutFactory = new RemoteScriptExecutor(
            machine(null),
            settings(),
            (host, user, key, port) -> {
                throw new CommandTimeoutException();
            },
            Map.of()
        );
        assertThatThrownBy(() ->
            timeoutFactory.run(
                Path.of("/opt/aiops/echo.sh"),
                List.of(),
                1.0,
                null
            )
        )
            .isInstanceOfSatisfying(ActionError.class, error -> {
                assertThat(error.code()).isEqualTo("TIMEOUT");
                assertThat(error.exitCode()).isEqualTo(5);
            });
    }
}
