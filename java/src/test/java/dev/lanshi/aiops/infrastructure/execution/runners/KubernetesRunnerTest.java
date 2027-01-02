package dev.lanshi.aiops.infrastructure.execution.runners;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

class KubernetesRunnerTest {

    private static final class FakeAppsApi
        implements KubernetesAppsClient {

        private DeploymentState deployment;
        private final List<String> readCalls = new ArrayList<>();
        private final List<Map<String, Object>> patchCalls =
            new ArrayList<>();
        private RuntimeException raiseOnPatch;
        private RuntimeException raiseOnRead;
        private long patchDelayMs;

        FakeAppsApi(DeploymentState deployment) {
            this.deployment = deployment;
        }

        @Override
        public DeploymentDescriptor patchNamespacedDeployment(
            String namespace,
            String name,
            Map<String, Object> patch
        ) {
            if (raiseOnPatch != null) {
                throw raiseOnPatch;
            }
            if (patchDelayMs > 0) {
                try {
                    Thread.sleep(patchDelayMs);
                } catch (InterruptedException exception) {
                    Thread.currentThread().interrupt();
                }
            }
            patchCalls.add(
                Map.of(
                    "namespace",
                    namespace,
                    "name",
                    name,
                    "patch",
                    patch
                )
            );
            return new DeploymentDescriptor(deployment.name());
        }

        @Override
        public DeploymentState readNamespacedDeployment(
            String namespace,
            String name
        ) {
            readCalls.add(namespace + "/" + name);
            if (raiseOnRead != null) {
                throw raiseOnRead;
            }
            return deployment;
        }
    }

    private static final class FakeCoreApi
        implements KubernetesCoreClient {

        private final List<String> logCalls = new ArrayList<>();

        @Override
        public String readNamespacedPodLog(
            String namespace,
            String name,
            int tailLines
        ) {
            logCalls.add(
                namespace + "/" + name + "/" + tailLines
            );
            return "pod log password=supersesecret\n";
        }
    }

    private static DeploymentState sampleDeployment(
        int ready,
        int desired
    ) {
        return new DeploymentState(
            "web",
            desired,
            ready,
            ready,
            ready
        );
    }

    @Test
    void restartStatusLogsAndPolicy() {
        var apps = new FakeAppsApi(sampleDeployment(2, 2));
        var core = new FakeCoreApi();
        var runner = new KubernetesRunner(
            Set.of("payments"),
            apps,
            core
        );
        var result = runner.restartDeployment(
            "payments",
            "web",
            5.0
        );
        assertThat(result)
            .containsEntry("namespace", "payments")
            .containsEntry("deployment", "web")
            .containsEntry("operation", "restart")
            .containsEntry("name", "web");
        assertThat(apps.patchCalls).hasSize(1);
        var patch = apps.patchCalls.getFirst();
        assertThat(patch)
            .containsEntry("namespace", "payments")
            .containsEntry("name", "web");
        @SuppressWarnings("unchecked")
        var patchBody = (Map<String, Object>) patch.get("patch");
        @SuppressWarnings("unchecked")
        var spec = (Map<String, Object>) patchBody.get("spec");
        @SuppressWarnings("unchecked")
        var template = (Map<String, Object>) spec.get("template");
        @SuppressWarnings("unchecked")
        var metadata = (Map<String, Object>) template.get(
            "metadata"
        );
        @SuppressWarnings("unchecked")
        var annotations = (Map<String, Object>) metadata.get(
            "annotations"
        );
        assertThat(annotations)
            .containsKey("kubectl.kubernetes.io/restartedAt");

        var status = runner.deploymentStatus("payments", "web");
        assertThat(status)
            .containsEntry("healthy", true)
            .containsEntry("desired", 2)
            .containsEntry("ready", 2);

        var degradedApps = new FakeAppsApi(
            sampleDeployment(1, 2)
        );
        var degraded = new KubernetesRunner(
            Set.of("payments"),
            degradedApps,
            core
        );
        assertThat(
            degraded.deploymentStatus("payments", "web")
        ).containsEntry("healthy", false);

        var logs = runner.podLogs("payments", "web-abc", 25);
        assertThat(logs).containsEntry("tail", 25);
        assertThat(String.valueOf(logs.get("logs")))
            .doesNotContain("supersesecret")
            .contains("REDACTED");
        assertThat(core.logCalls).containsExactly(
            "payments/web-abc/25"
        );

        assertThatThrownBy(() ->
            runner.restartDeployment("default", "web")
        )
            .isInstanceOfSatisfying(RunnerError.class, error ->
                assertThat(error.code()).isEqualTo(
                    "RUNNER_FORBIDDEN_TARGET"
                )
            );

        assertThatThrownBy(() ->
            runner.restartDeployment("payments", "WEB_BAD")
        )
            .isInstanceOfSatisfying(RunnerError.class, error ->
                assertThat(error.code()).isEqualTo(
                    "RUNNER_INVALID_TARGET"
                )
            );

        apps.raiseOnRead = new RunnerClientException(404, "missing");
        assertThatThrownBy(() ->
            runner.deploymentStatus("payments", "missing")
        )
            .isInstanceOfSatisfying(RunnerError.class, error ->
                assertThat(error.code()).isEqualTo("RUNNER_NOT_FOUND")
            );

        apps.raiseOnRead = new RunnerClientException(
            403,
            "forbidden"
        );
        assertThatThrownBy(() ->
            runner.deploymentStatus("payments", "web")
        )
            .isInstanceOfSatisfying(RunnerError.class, error ->
                assertThat(error.code()).isEqualTo("RUNNER_FORBIDDEN")
            );

        apps.raiseOnRead = new RunnerClientException(504, "timeout");
        assertThatThrownBy(() ->
            runner.deploymentStatus("payments", "web")
        )
            .isInstanceOfSatisfying(RunnerError.class, error ->
                assertThat(error.code()).isEqualTo("RUNNER_TIMEOUT")
            );
    }

    @Test
    void timeoutAndUnavailableClientFactory() {
        var slowApps = new FakeAppsApi(sampleDeployment(2, 2));
        slowApps.patchDelayMs = 500;
        var runner = new KubernetesRunner(
            Set.of("payments"),
            slowApps,
            new FakeCoreApi()
        );
        assertThatThrownBy(() ->
            runner.restartDeployment("payments", "web", 0.05)
        )
            .isInstanceOfSatisfying(RunnerError.class, error ->
                assertThat(error.code()).isEqualTo("RUNNER_TIMEOUT")
            );

        var unavailable = new KubernetesRunner(
            Set.of("payments"),
            null,
            null,
            () -> {
                throw new IllegalStateException("no kubeconfig");
            },
            30.0
        );
        assertThatThrownBy(() ->
            unavailable.deploymentStatus("payments", "web")
        )
            .isInstanceOfSatisfying(RunnerError.class, error ->
                assertThat(error.code()).isEqualTo("RUNNER_UNAVAILABLE")
            );
    }
}
