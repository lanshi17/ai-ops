package dev.lanshi.aiops.infrastructure.execution.runners;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

class DockerRunnerTest {

    private static final class DockerNotFoundException
        extends RuntimeException {

        DockerNotFoundException(String message) {
            super(message);
        }
    }

    private static final class FakeContainer implements DockerContainer {

        private final String name;
        private String status;
        private RuntimeException throwOnRestart;
        private final List<Integer> restarted = new ArrayList<>();
        private final List<Integer> logCalls = new ArrayList<>();
        private long restartDelayMs;

        FakeContainer(String name) {
            this(name, "running");
        }

        FakeContainer(String name, String status) {
            this.name = name;
            this.status = status;
        }

        @Override
        public String id() {
            return "container-id-" + name;
        }

        @Override
        public String status() {
            return status;
        }

        @Override
        public String restart(int timeoutSeconds) {
            if (throwOnRestart != null) {
                throw throwOnRestart;
            }
            if (restartDelayMs > 0) {
                try {
                    Thread.sleep(restartDelayMs);
                } catch (InterruptedException exception) {
                    Thread.currentThread().interrupt();
                }
            }
            restarted.add(timeoutSeconds);
            status = "running";
            return id();
        }

        @Override
        public String logs(int tail) {
            logCalls.add(tail);
            return "line1 token=topsecretvalue line2\n";
        }

        @Override
        public Map<String, Object> attributes() {
            return Map.of("State", Map.of("Status", status));
        }
    }

    private static class FakeDockerClient implements DockerClient {

        private final Map<String, DockerContainer> containers;

        FakeDockerClient(Map<String, DockerContainer> containers) {
            this.containers = containers;
        }

        @Override
        public DockerContainer getContainer(String name) {
            var container = containers.get(name);
            if (container == null) {
                throw new DockerNotFoundException(
                    "no such container"
                );
            }
            return container;
        }
    }

    @Test
    void successPolicyNotFoundAndRedaction() {
        var container = new FakeContainer("web-1");
        var client = new FakeDockerClient(
            Map.of("web-1", container)
        );
        var runner = new DockerRunner(Set.of("web-*"), client);

        var result = runner.restartContainer("web-1", 5.0);
        assertThat(result)
            .containsEntry("operation", "restart")
            .containsEntry("status", "running")
            .containsEntry("container_id", "container-id-web-1");
        assertThat(container.restarted).containsExactly(5);

        var status = runner.containerStatus("web-1");
        assertThat(status).containsEntry("running", true);

        var logs = runner.containerLogs("web-1", 20);
        assertThat(logs).containsEntry("tail", 20);
        assertThat(String.valueOf(logs.get("logs")))
            .doesNotContain("topsecretvalue")
            .contains("REDACTED");
        assertThat(container.logCalls).containsExactly(20);

        assertThatThrownBy(() -> runner.restartContainer("db-1"))
            .isInstanceOfSatisfying(RunnerError.class, error ->
                assertThat(error.code()).isEqualTo(
                    "RUNNER_FORBIDDEN_TARGET"
                )
            );

        assertThatThrownBy(() ->
            runner.restartContainer("web-1;rm")
        )
            .isInstanceOfSatisfying(RunnerError.class, error ->
                assertThat(error.code()).isEqualTo(
                    "RUNNER_INVALID_TARGET"
                )
            );

        assertThatThrownBy(() ->
            runner.restartContainer("web-missing")
        )
            .isInstanceOfSatisfying(RunnerError.class, error ->
                assertThat(error.code()).isEqualTo("RUNNER_NOT_FOUND")
            );

        var denied = new DockerRunner(Set.of(), client);
        assertThatThrownBy(() ->
            denied.restartContainer("web-1")
        )
            .isInstanceOfSatisfying(RunnerError.class, error ->
                assertThat(error.code()).isEqualTo(
                    "RUNNER_FORBIDDEN_TARGET"
                )
            );
    }

    @Test
    void timeoutAndClientFailureClassification() {
        var slow = new FakeContainer("web-1");
        slow.restartDelayMs = 500;
        var slowClient = new FakeDockerClient(Map.of("web-1", slow));
        var runner = new DockerRunner(Set.of("web-1"), slowClient);
        assertThatThrownBy(() ->
            runner.restartContainer("web-1", 0.05)
        )
            .isInstanceOfSatisfying(RunnerError.class, error ->
                assertThat(error.code()).isEqualTo("RUNNER_TIMEOUT")
            );

        var permissionClient = new FakeDockerClient(Map.of()) {
            @Override
            public DockerContainer getContainer(String name) {
                throw new RunnerClientException(
                    403,
                    "permission denied"
                );
            }
        };
        var permissionRunner = new DockerRunner(
            Set.of("web-1"),
            permissionClient
        );
        assertThatThrownBy(() ->
            permissionRunner.containerStatus("web-1")
        )
            .isInstanceOfSatisfying(RunnerError.class, error ->
                assertThat(error.code()).isEqualTo("RUNNER_FORBIDDEN")
            );

        var timeoutRunner = new DockerRunner(
            Set.of("web-1"),
            name -> {
                throw new RunnerClientException(
                    504,
                    "gateway timeout"
                );
            }
        );
        assertThatThrownBy(() ->
            timeoutRunner.containerStatus("web-1")
        )
            .isInstanceOfSatisfying(RunnerError.class, error ->
                assertThat(error.code()).isEqualTo("RUNNER_TIMEOUT")
            );
    }
}
