package dev.lanshi.aiops.infrastructure.execution.runners;

/**
 * Kubernetes Deployment replica readiness snapshot.
 */
public record DeploymentState(
    String name,
    int desiredReplicas,
    int readyReplicas,
    int availableReplicas,
    int updatedReplicas
) {}
