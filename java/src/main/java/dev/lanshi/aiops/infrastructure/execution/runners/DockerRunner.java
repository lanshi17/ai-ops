package dev.lanshi.aiops.infrastructure.execution.runners;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Docker operations restricted to allowlisted container patterns.
 */
public final class DockerRunner {

    private final List<String> allowedContainers;
    private DockerClient client;
    private final DockerClientFactory clientFactory;
    private final double defaultTimeout;

    public DockerRunner(Collection<String> allowedContainers) {
        this(allowedContainers, null, null, 30.0);
    }

    public DockerRunner(
        Collection<String> allowedContainers,
        DockerClient client
    ) {
        this(allowedContainers, client, null, 30.0);
    }

    public DockerRunner(
        Collection<String> allowedContainers,
        DockerClient client,
        DockerClientFactory clientFactory,
        double defaultTimeout
    ) {
        this.allowedContainers = List.copyOf(allowedContainers);
        this.client = client;
        this.clientFactory = clientFactory;
        this.defaultTimeout = defaultTimeout;
    }

    public Map<String, Object> restartContainer(String container) {
        return restartContainer(container, null);
    }

    public Map<String, Object> restartContainer(
        String container,
        Double timeout
    ) {
        var name = checkContainer(container);
        double effectiveTimeout = timeout == null
            ? defaultTimeout
            : timeout;
        if (effectiveTimeout <= 0) {
            throw new RunnerError(
                "RUNNER_TIMEOUT",
                "Docker restart timed out"
            );
        }
        var initialTarget = getContainer(name, effectiveTimeout);
        try {
            var rawResult = callRestart(
                initialTarget,
                Math.max(1, (int) effectiveTimeout),
                effectiveTimeout
            );
            var statusTarget = initialTarget;
            var status = readStatus(statusTarget, effectiveTimeout);
            if (status == null || status.isBlank()) {
                statusTarget = getContainer(name, effectiveTimeout);
                status = readStatus(statusTarget, effectiveTimeout);
            }
            if (status == null || status.isBlank()) {
                status = attributeStateStatus(statusTarget)
                    .orElse("restarted");
            }
            var containerId = readId(statusTarget, effectiveTimeout);
            var result = new LinkedHashMap<String, Object>();
            result.put("container", name);
            result.put("operation", "restart");
            result.put("status", status);
            result.put("container_id", containerId);
            result.put(
                "result",
                RunnerSupport.cleanOutput(rawResult, 256)
            );
            return result;
        } catch (RunnerError error) {
            throw error;
        } catch (RuntimeException exception) {
            throw classify(exception);
        }
    }

    private String callRestart(
        DockerContainer target,
        int timeoutSeconds,
        double timeout
    ) {
        return call(
            () -> target.restart(timeoutSeconds),
            "docker-restart",
            timeout
        );
    }

    private String readStatus(
        DockerContainer target,
        double timeout
    ) {
        return call(
            target::status,
            "docker-status",
            timeout
        );
    }

    private String readId(DockerContainer target, double timeout) {
        return call(
            target::id,
            "docker-id",
            timeout
        );
    }

    public Map<String, Object> containerStatus(String container) {
        return containerStatus(container, null);
    }

    public Map<String, Object> containerStatus(
        String container,
        Double timeout
    ) {
        var name = checkContainer(container);
        double effectiveTimeout = timeout == null
            ? defaultTimeout
            : timeout;
        var target = getContainer(name, effectiveTimeout);
        var status = call(
            target::status,
            "docker-status",
            effectiveTimeout
        );
        if (status == null || status.isBlank()) {
            status = attributeStateStatus(target).orElse("unknown");
        }
        var containerId = call(
            target::id,
            "docker-id",
            effectiveTimeout
        );
        var result = new LinkedHashMap<String, Object>();
        result.put("container", name);
        result.put("operation", "status");
        result.put("status", status);
        result.put("running", "running".equals(status));
        result.put("container_id", containerId);
        return result;
    }

    public Map<String, Object> containerLogs(String container, int tail) {
        return containerLogs(container, tail, null);
    }

    public Map<String, Object> containerLogs(
        String container,
        int tail,
        Double timeout
    ) {
        var name = checkContainer(container);
        int boundedTail = Math.max(1, Math.min(tail, 1000));
        double effectiveTimeout = timeout == null
            ? defaultTimeout
            : timeout;
        var target = getContainer(name, effectiveTimeout);
        var raw = call(
            () -> target.logs(boundedTail),
            "docker-logs",
            effectiveTimeout
        );
        var result = new LinkedHashMap<String, Object>();
        result.put("container", name);
        result.put("operation", "logs");
        result.put("tail", boundedTail);
        result.put("logs", RunnerSupport.cleanOutput(raw, 4096));
        return result;
    }

    private String checkContainer(String container) {
        var clean = RunnerSupport.validateContainer(container);
        if (allowedContainers.isEmpty()) {
            throw new RunnerError(
                "RUNNER_FORBIDDEN_TARGET",
                "No Docker containers are allowlisted"
            );
        }
        boolean allowed = allowedContainers
            .stream()
            .anyMatch(pattern ->
                RunnerSupport.fnmatchCase(clean, pattern)
            );
        if (!allowed) {
            throw new RunnerError(
                "RUNNER_FORBIDDEN_TARGET",
                "Docker container is not allowlisted"
            );
        }
        return clean;
    }

    private DockerClient getClient() {
        if (client != null) {
            return client;
        }
        DockerClientFactory factory = clientFactory == null
            ? DockerCliClient::new
            : clientFactory;
        try {
            client = factory.create();
        } catch (RuntimeException exception) {
            throw new RunnerError(
                "RUNNER_UNAVAILABLE",
                "Docker client unavailable"
            );
        }
        return client;
    }

    private DockerContainer getContainer(
        String container,
        double timeout
    ) {
        var currentClient = getClient();
        try {
            return call(
                () -> currentClient.getContainer(container),
                "docker-get",
                timeout
            );
        } catch (RunnerError error) {
            if ("RUNNER_COMMAND_FAILED".equals(error.code())) {
                throw new RunnerError(
                    "RUNNER_NOT_FOUND",
                    "Docker container not found"
                );
            }
            throw error;
        }
    }

    private static java.util.Optional<String> attributeStateStatus(
        DockerContainer target
    ) {
        var attrs = target.attributes();
        if (attrs == null) {
            return java.util.Optional.empty();
        }
        Object state = attrs.get("State");
        if (!(state instanceof Map<?, ?> stateMap)) {
            return java.util.Optional.empty();
        }
        Object status = stateMap.get("Status");
        return status instanceof String text
            ? java.util.Optional.of(text)
            : java.util.Optional.empty();
    }

    private <T> T call(
        java.util.function.Supplier<T> supplier,
        String operation,
        double timeout
    ) {
        return RunnerSupport.classifyClientCall(
            supplier,
            timeout,
            operation,
            DockerRunner::classify
        );
    }

    private static RunnerError classify(RuntimeException exception) {
        if (exception instanceof RunnerError error) {
            return error;
        }
        int status = RunnerSupport.statusCode(exception);
        if (
            RunnerSupport.nameContains(exception, "notfound")
                || status == 404
        ) {
            return new RunnerError(
                "RUNNER_NOT_FOUND",
                "Docker container not found"
            );
        }
        if (
            RunnerSupport.nameContains(exception, "timeout")
                || status == 408
                || status == 504
        ) {
            return new RunnerError(
                "RUNNER_TIMEOUT",
                "Docker operation timed out"
            );
        }
        if (
            RunnerSupport.nameContains(exception, "permission")
                || status == 403
        ) {
            return new RunnerError(
                "RUNNER_FORBIDDEN",
                "Docker permission denied"
            );
        }
        if (
            RunnerSupport.nameContains(exception, "connection")
                || RunnerSupport.nameContains(exception, "docker")
        ) {
            return new RunnerError(
                "RUNNER_UNAVAILABLE",
                "Docker daemon unavailable"
            );
        }
        return new RunnerError(
            "RUNNER_COMMAND_FAILED",
            "Docker operation failed"
        );
    }
}
