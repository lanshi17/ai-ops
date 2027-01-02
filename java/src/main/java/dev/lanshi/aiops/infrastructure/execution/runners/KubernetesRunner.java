package dev.lanshi.aiops.infrastructure.execution.runners;

import java.time.Instant;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Kubernetes deployment/log operations restricted to allowlisted namespaces.
 */
public final class KubernetesRunner {

    private final Set<String> allowedNamespaces;
    private KubernetesAppsClient appsApi;
    private KubernetesCoreClient coreApi;
    private final KubernetesClientFactory clientFactory;
    private final double defaultTimeout;

    public KubernetesRunner(Collection<String> allowedNamespaces) {
        this(allowedNamespaces, null, null, null, 30.0);
    }

    public KubernetesRunner(
        Collection<String> allowedNamespaces,
        KubernetesAppsClient appsApi,
        KubernetesCoreClient coreApi
    ) {
        this(allowedNamespaces, appsApi, coreApi, null, 30.0);
    }

    public KubernetesRunner(
        Collection<String> allowedNamespaces,
        KubernetesAppsClient appsApi,
        KubernetesCoreClient coreApi,
        KubernetesClientFactory clientFactory,
        double defaultTimeout
    ) {
        this.allowedNamespaces = Set.copyOf(allowedNamespaces);
        this.appsApi = appsApi;
        this.coreApi = coreApi;
        this.clientFactory = clientFactory;
        this.defaultTimeout = defaultTimeout;
    }

    public Map<String, Object> restartDeployment(
        String namespace,
        String deployment
    ) {
        return restartDeployment(namespace, deployment, null);
    }

    public Map<String, Object> restartDeployment(
        String namespace,
        String deployment,
        Double timeout
    ) {
        var cleanNamespace = validateNamespace(namespace);
        var cleanDeployment = RunnerSupport.validateK8sName(
            deployment,
            "deployment"
        );
        double effectiveTimeout = timeout == null
            ? defaultTimeout
            : timeout;
        ensureClients();
        var api = appsApi;
        if (api == null) {
            throw new RunnerError(
                "RUNNER_UNAVAILABLE",
                "Kubernetes Apps API unavailable"
            );
        }
        var restartedAt = Instant.now().toString();
        var annotations = new LinkedHashMap<String, Object>();
        annotations.put(
            "kubectl.kubernetes.io/restartedAt",
            restartedAt
        );
        var metadata = new LinkedHashMap<String, Object>();
        metadata.put("annotations", annotations);
        var template = new LinkedHashMap<String, Object>();
        template.put("metadata", metadata);
        var spec = new LinkedHashMap<String, Object>();
        spec.put("template", template);
        var patch = new LinkedHashMap<String, Object>();
        patch.put("spec", spec);
        var updated = call(
            () -> api.patchNamespacedDeployment(
                cleanNamespace,
                cleanDeployment,
                patch
            ),
            "k8s-restart-deployment",
            effectiveTimeout
        );
        var result = new LinkedHashMap<String, Object>();
        result.put("namespace", cleanNamespace);
        result.put("deployment", cleanDeployment);
        result.put("operation", "restart");
        result.put("restarted_at", restartedAt);
        String name = updated != null
            && updated.name() != null
            && !updated.name().isBlank()
            ? updated.name()
            : cleanDeployment;
        result.put("name", name);
        return result;
    }

    public Map<String, Object> deploymentStatus(
        String namespace,
        String deployment
    ) {
        return deploymentStatus(namespace, deployment, null);
    }

    public Map<String, Object> deploymentStatus(
        String namespace,
        String deployment,
        Double timeout
    ) {
        var cleanNamespace = validateNamespace(namespace);
        var cleanDeployment = RunnerSupport.validateK8sName(
            deployment,
            "deployment"
        );
        double effectiveTimeout = timeout == null
            ? defaultTimeout
            : timeout;
        ensureClients();
        var api = appsApi;
        if (api == null) {
            throw new RunnerError(
                "RUNNER_UNAVAILABLE",
                "Kubernetes Apps API unavailable"
            );
        }
        var current = call(
            () -> api.readNamespacedDeployment(
                cleanNamespace,
                cleanDeployment
            ),
            "k8s-deployment-status",
            effectiveTimeout
        );
        int desired = current.desiredReplicas();
        int ready = current.readyReplicas();
        int available = current.availableReplicas();
        int updated = current.updatedReplicas();
        boolean healthy = desired > 0 && ready >= desired
            && available >= desired;
        var result = new LinkedHashMap<String, Object>();
        result.put("namespace", cleanNamespace);
        result.put("deployment", cleanDeployment);
        result.put("operation", "status");
        result.put("desired", desired);
        result.put("ready", ready);
        result.put("available", available);
        result.put("updated", updated);
        result.put("healthy", healthy);
        return result;
    }

    public Map<String, Object> podLogs(
        String namespace,
        String pod,
        int tail
    ) {
        return podLogs(namespace, pod, tail, null);
    }

    public Map<String, Object> podLogs(
        String namespace,
        String pod,
        int tail,
        Double timeout
    ) {
        var cleanNamespace = validateNamespace(namespace);
        var cleanPod = RunnerSupport.validateK8sName(pod, "pod");
        int boundedTail = Math.max(1, Math.min(tail, 1000));
        double effectiveTimeout = timeout == null
            ? defaultTimeout
            : timeout;
        ensureClients();
        var api = coreApi;
        if (api == null) {
            throw new RunnerError(
                "RUNNER_UNAVAILABLE",
                "Kubernetes Core API unavailable"
            );
        }
        var raw = call(
            () -> api.readNamespacedPodLog(
                cleanNamespace,
                cleanPod,
                boundedTail
            ),
            "k8s-pod-logs",
            effectiveTimeout
        );
        var result = new LinkedHashMap<String, Object>();
        result.put("namespace", cleanNamespace);
        result.put("pod", cleanPod);
        result.put("operation", "logs");
        result.put("tail", boundedTail);
        result.put("logs", RunnerSupport.cleanOutput(raw, 4096));
        return result;
    }

    private String validateNamespace(String namespace) {
        RunnerSupport.validateK8sName(namespace, "namespace");
        RunnerSupport.ensureAllowed(
            namespace,
            allowedNamespaces,
            "kubernetes_namespace"
        );
        return namespace;
    }

    private void ensureClients() {
        if (appsApi != null && coreApi != null) {
            return;
        }
        if (clientFactory != null) {
            KubernetesClientFactory.Clients clients;
            try {
                clients = clientFactory.create();
            } catch (RuntimeException exception) {
                throw new RunnerError(
                    "RUNNER_UNAVAILABLE",
                    "Kubernetes client factory failed"
                );
            }
            if (clients == null) {
                throw new RunnerError(
                    "RUNNER_UNAVAILABLE",
                    "Kubernetes client factory failed"
                );
            }
            if (appsApi == null) {
                appsApi = clients.apps();
            }
            if (coreApi == null) {
                coreApi = clients.core();
            }
            return;
        }
        var cli = new KubectlCliClient();
        appsApi = cli;
        coreApi = cli;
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
            KubernetesRunner::classify
        );
    }

    private static RunnerError classify(RuntimeException exception) {
        if (exception instanceof RunnerError error) {
            return error;
        }
        int status = RunnerSupport.statusCode(exception);
        if (
            status == 404
                || RunnerSupport.nameContains(exception, "notfound")
        ) {
            return new RunnerError(
                "RUNNER_NOT_FOUND",
                "Kubernetes resource not found"
            );
        }
        if (
            status == 403
                || RunnerSupport.nameContains(exception, "forbidden")
        ) {
            return new RunnerError(
                "RUNNER_FORBIDDEN",
                "Kubernetes permission denied"
            );
        }
        if (
            status == 408
                || status == 504
                || RunnerSupport.nameContains(exception, "timeout")
        ) {
            return new RunnerError(
                "RUNNER_TIMEOUT",
                "Kubernetes request timed out"
            );
        }
        return new RunnerError(
            "RUNNER_COMMAND_FAILED",
            "Kubernetes operation failed"
        );
    }
}
