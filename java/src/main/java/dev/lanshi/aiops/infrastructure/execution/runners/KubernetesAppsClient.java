package dev.lanshi.aiops.infrastructure.execution.runners;

import java.util.Map;

/**
 * Port for Kubernetes Deployment operations.
 */
public interface KubernetesAppsClient {

    DeploymentDescriptor patchNamespacedDeployment(
        String namespace,
        String name,
        Map<String, Object> patch
    );

    DeploymentState readNamespacedDeployment(
        String namespace,
        String name
    );
}
