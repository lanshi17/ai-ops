package dev.lanshi.aiops.infrastructure.execution.runners;

/**
 * Port for Kubernetes pod log operations.
 */
public interface KubernetesCoreClient {

    String readNamespacedPodLog(
        String namespace,
        String name,
        int tailLines
    );
}
