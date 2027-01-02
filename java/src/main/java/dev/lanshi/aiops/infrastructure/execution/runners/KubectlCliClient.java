package dev.lanshi.aiops.infrastructure.execution.runners;

import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import tools.jackson.databind.json.JsonMapper;

/**
 * Kubernetes port adapter backed by fixed-argv kubectl invocations.
 */
public final class KubectlCliClient
    implements KubernetesAppsClient, KubernetesCoreClient,
    KubernetesClientFactory {

    private static final double COMMAND_TIMEOUT_SECONDS = 30.0;

    private final CommandRunner commandRunner;
    private final JsonCodec codec;

    public KubectlCliClient() {
        this(
            new ProcessCommandRunner(),
            new JsonCodec(JsonMapper.builder().build())
        );
    }

    public KubectlCliClient(
        CommandRunner commandRunner,
        JsonCodec codec
    ) {
        this.commandRunner = commandRunner;
        this.codec = codec;
    }

    @Override
    public Clients create() {
        return new Clients(this, this);
    }

    @Override
    public DeploymentDescriptor patchNamespacedDeployment(
        String namespace,
        String name,
        Map<String, Object> patch
    ) {
        var result = run(
            List.of(
                "kubectl",
                "-n",
                namespace,
                "patch",
                "deployment",
                name,
                "--type",
                "merge",
                "-p",
                codec.write(patch)
            )
        );
        requireSuccess(result);
        return new DeploymentDescriptor(name);
    }

    @Override
    public DeploymentState readNamespacedDeployment(
        String namespace,
        String name
    ) {
        var result = run(
            List.of(
                "kubectl",
                "-n",
                namespace,
                "get",
                "deployment",
                name,
                "-o",
                "json"
            )
        );
        requireSuccess(result);
        Object parsed;
        try {
            parsed = codec.parse(result.stdout());
        } catch (RuntimeException exception) {
            throw new RunnerClientException(
                500,
                "Kubernetes response was not valid JSON",
                exception
            );
        }
        if (!(parsed instanceof Map<?, ?> root)) {
            throw new RunnerClientException(
                500,
                "Kubernetes response root must be an object"
            );
        }
        var metadata = root.get("metadata") instanceof Map<?, ?> map
            ? map
            : Map.of();
        var spec = root.get("spec") instanceof Map<?, ?> map
            ? map
            : Map.of();
        var status = root.get("status") instanceof Map<?, ?> map
            ? map
            : Map.of();
        String actualName = metadata.get("name") instanceof String text
            ? text
            : name;
        int desired = spec.containsKey("replicas")
            ? integerValue(spec.get("replicas"))
            : 1;
        return new DeploymentState(
            actualName,
            desired,
            integerValue(status.get("ready_replicas")),
            integerValue(status.get("available_replicas")),
            integerValue(status.get("updated_replicas"))
        );
    }

    @Override
    public String readNamespacedPodLog(
        String namespace,
        String name,
        int tailLines
    ) {
        var result = run(
            List.of(
                "kubectl",
                "-n",
                namespace,
                "logs",
                name,
                "--tail=" + tailLines
            )
        );
        requireSuccess(result);
        return result.stdout();
    }

    private CommandResult run(List<String> argv) {
        return commandRunner.run(argv, COMMAND_TIMEOUT_SECONDS);
    }

    private static int integerValue(Object value) {
        return value instanceof Number number ? number.intValue() : 0;
    }

    private static void requireSuccess(CommandResult result) {
        if (result.exitCode() == 0) {
            return;
        }
        var text = (
            result.stderr() + "\n" + result.stdout()
        ).toLowerCase(Locale.ROOT);
        if (
            text.contains("notfound")
                || text.contains("not found")
        ) {
            throw new RunnerClientException(
                404,
                "Kubernetes resource not found"
            );
        }
        if (
            text.contains("forbidden")
                || text.contains("unauthorized")
                || text.contains("permission denied")
        ) {
            throw new RunnerClientException(
                403,
                "Kubernetes permission denied"
            );
        }
        if (
            text.contains("timeout")
                || text.contains("timed out")
                || text.contains("deadline exceeded")
        ) {
            throw new RunnerClientException(
                504,
                "Kubernetes request timed out"
            );
        }
        if (
            text.contains("connection refused")
                || text.contains("unable to connect")
                || text.contains("the connection to the server")
        ) {
            throw new RunnerError(
                "RUNNER_UNAVAILABLE",
                "Kubernetes configuration unavailable"
            );
        }
        throw new RunnerClientException(
            500,
            "Kubernetes operation failed"
        );
    }
}
