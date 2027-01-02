package dev.lanshi.aiops.infrastructure.execution.runners;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.Path;
import tools.jackson.databind.json.JsonMapper;

class RunnerClientsTest {

    @TempDir
    Path tempDir;

    @Test
    void processCommandRunnerCapturesOutputAndErrors() {
        var runner = new ProcessCommandRunner();
        var output = runner.run(List.of("printf", "hello"), 2.0);
        assertThat(output.exitCode()).isZero();
        assertThat(output.stdout()).isEqualTo("hello");
        assertThat(output.stderr()).isEmpty();

        var failing = runner.run(
            List.of("ls", "/definitely-not-existing-aiops-path"),
            2.0
        );
        assertThat(failing.exitCode()).isNotZero();
        assertThat(failing.stderr()).isNotBlank();

        var started = System.nanoTime();
        assertThatThrownBy(() ->
            runner.run(List.of("sleep", "1"), 0.05)
        )
            .isInstanceOfSatisfying(RunnerError.class, error ->
                assertThat(error.code()).isEqualTo("RUNNER_TIMEOUT")
            );
        assertThat(
            (System.nanoTime() - started) / 1_000_000.0
        ).isLessThan(1000.0);

        assertThatThrownBy(() ->
            runner.run(
                List.of("definitely-not-a-command-aiops"),
                1.0
            )
        )
            .isInstanceOfSatisfying(RunnerError.class, error ->
                assertThat(error.code()).isEqualTo("RUNNER_UNAVAILABLE")
            );
        assertThatThrownBy(() -> runner.run(List.of(), 1.0))
            .isInstanceOfSatisfying(RunnerError.class, error ->
                assertThat(error.code()).isEqualTo(
                    "RUNNER_COMMAND_FAILED"
                )
            );
    }

    @Test
    void dockerCliClientUsesFixedArgvAndClassifiesFailures() {
        var calls = new ArrayList<List<String>>();
        CommandRunner commandRunner = (argv, timeout) -> {
            calls.add(List.copyOf(argv));
            if (argv.contains("inspect")) {
                if (argv.contains("{{.Id}}")) {
                    return new CommandResult(0, "container-id-web-1\n", "");
                }
                return new CommandResult(0, "running\n", "");
            }
            if (argv.contains("restart")) {
                return new CommandResult(0, "web-1\n", "");
            }
            if (argv.contains("logs")) {
                return new CommandResult(0, "line", "warning");
            }
            throw new AssertionError("unexpected argv " + argv);
        };
        var client = new DockerCliClient(commandRunner);
        var container = client.getContainer("web-1");
        assertThat(container.status()).isEqualTo("running");
        assertThat(container.id()).isEqualTo("container-id-web-1");
        assertThat(container.restart(5)).isEqualTo("web-1");
        assertThat(container.logs(20)).isEqualTo("linewarning");
        assertThat(calls).containsExactly(
            List.of(
                "docker",
                "inspect",
                "--format",
                "{{.State.Status}}",
                "web-1"
            ),
            List.of(
                "docker",
                "inspect",
                "--format",
                "{{.Id}}",
                "web-1"
            ),
            List.of("docker", "restart", "-t", "5", "web-1"),
            List.of("docker", "logs", "--tail", "20", "web-1")
        );

        var missingClient = new DockerCliClient((argv, timeout) ->
            new CommandResult(1, "", "Error: No such container: web-1")
        );
        assertThatThrownBy(() ->
            missingClient.getContainer("web-1").status()
        )
            .isInstanceOfSatisfying(RunnerClientException.class, error ->
                assertThat(error.statusCode()).isEqualTo(404)
            );

        var permissionClient = new DockerCliClient((argv, timeout) ->
            new CommandResult(1, "", "permission denied")
        );
        assertThatThrownBy(() ->
            permissionClient.getContainer("web-1").status()
        )
            .isInstanceOfSatisfying(RunnerClientException.class, error ->
                assertThat(error.statusCode()).isEqualTo(403)
            );

        var unavailableClient = new DockerCliClient((argv, timeout) ->
            new CommandResult(1, "", "Cannot connect to the Docker daemon")
        );
        assertThatThrownBy(() ->
            unavailableClient.getContainer("web-1").status()
        )
            .isInstanceOfSatisfying(RunnerError.class, error ->
                assertThat(error.code()).isEqualTo("RUNNER_UNAVAILABLE")
            );

        var genericClient = new DockerCliClient((argv, timeout) ->
            new CommandResult(1, "", "boom")
        );
        assertThatThrownBy(() ->
            genericClient.getContainer("web-1").restart(5)
        )
            .isInstanceOfSatisfying(RunnerClientException.class, error ->
                assertThat(error.statusCode()).isEqualTo(500)
            );
    }

    @Test
    void kubectlCliClientBuildsPatchReadsStatusAndLogs() {
        var calls = new ArrayList<List<String>>();
        var codec = new JsonCodec(JsonMapper.builder().build());
        CommandRunner commandRunner = (argv, timeout) -> {
            calls.add(List.copyOf(argv));
            if (argv.contains("patch")) {
                return new CommandResult(0, "deployment.apps/web patched\n", "");
            }
            if (argv.contains("get")) {
                return new CommandResult(
                    0,
                    """
                    {"metadata":{"name":"web"},"spec":{"replicas":2},
                     "status":{"ready_replicas":2,"available_replicas":1,
                               "updated_replicas":2}}
                    """,
                    ""
                );
            }
            if (argv.contains("logs")) {
                return new CommandResult(0, "pod log\n", "");
            }
            throw new AssertionError("unexpected argv " + argv);
        };
        var client = new KubectlCliClient(commandRunner, codec);
        var patch = Map.<String, Object>of(
            "spec",
            Map.of(
                "template",
                Map.of(
                    "metadata",
                    Map.of(
                        "annotations",
                        Map.of(
                            "kubectl.kubernetes.io/restartedAt",
                            "2026-12-29T00:00:00Z"
                        )
                    )
                )
            )
        );
        var descriptor = client.patchNamespacedDeployment(
            "payments",
            "web",
            patch
        );
        assertThat(descriptor.name()).isEqualTo("web");

        var state = client.readNamespacedDeployment(
            "payments",
            "web"
        );
        assertThat(state).isEqualTo(
            new DeploymentState("web", 2, 2, 1, 2)
        );
        assertThat(
            client.readNamespacedPodLog("payments", "web-abc", 25)
        ).isEqualTo("pod log\n");
        assertThat(calls).hasSize(3);
        assertThat(calls.getFirst()).startsWith(
            "kubectl",
            "-n",
            "payments",
            "patch",
            "deployment",
            "web",
            "--type",
            "merge",
            "-p"
        );
        assertThat(calls.get(1)).containsExactly(
            "kubectl",
            "-n",
            "payments",
            "get",
            "deployment",
            "web",
            "-o",
            "json"
        );
        assertThat(calls.get(2)).containsExactly(
            "kubectl",
            "-n",
            "payments",
            "logs",
            "web-abc",
            "--tail=25"
        );

        var missing = new KubectlCliClient(
            (argv, timeout) -> new CommandResult(
                1,
                "",
                "Error from server (NotFound): deployments.apps \"web\" not found"
            ),
            codec
        );
        assertThatThrownBy(() ->
            missing.readNamespacedDeployment("payments", "web")
        )
            .isInstanceOfSatisfying(RunnerClientException.class, error ->
                assertThat(error.statusCode()).isEqualTo(404)
            );

        var forbidden = new KubectlCliClient(
            (argv, timeout) -> new CommandResult(
                1,
                "",
                "Error from server (Forbidden): forbidden"
            ),
            codec
        );
        assertThatThrownBy(() ->
            forbidden.readNamespacedDeployment("payments", "web")
        )
            .isInstanceOfSatisfying(RunnerClientException.class, error ->
                assertThat(error.statusCode()).isEqualTo(403)
            );

        var timeout = new KubectlCliClient(
            (argv, timeoutSeconds) -> new CommandResult(
                1,
                "",
                "context deadline exceeded"
            ),
            codec
        );
        assertThatThrownBy(() ->
            timeout.readNamespacedDeployment("payments", "web")
        )
            .isInstanceOfSatisfying(RunnerClientException.class, error ->
                assertThat(error.statusCode()).isEqualTo(504)
            );

        var unreachable = new KubectlCliClient(
            (argv, timeoutSeconds) -> new CommandResult(
                1,
                "",
                "The connection to the server was refused"
            ),
            codec
        );
        assertThatThrownBy(() ->
            unreachable.readNamespacedDeployment("payments", "web")
        )
            .isInstanceOfSatisfying(RunnerError.class, error ->
                assertThat(error.code()).isEqualTo("RUNNER_UNAVAILABLE")
            );

        var invalidJson = new KubectlCliClient(
            (argv, timeoutSeconds) -> new CommandResult(
                0,
                "{not-json",
                ""
            ),
            codec
        );
        assertThatThrownBy(() ->
            invalidJson.readNamespacedDeployment("payments", "web")
        )
            .isInstanceOfSatisfying(RunnerClientException.class, error ->
                assertThat(error.statusCode()).isEqualTo(500)
            );
    }
}
