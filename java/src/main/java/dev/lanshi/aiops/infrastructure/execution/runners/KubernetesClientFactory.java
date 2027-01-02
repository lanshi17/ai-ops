package dev.lanshi.aiops.infrastructure.execution.runners;

/**
 * Lazily creates Kubernetes Apps and Core API clients.
 */
@FunctionalInterface
public interface KubernetesClientFactory {

    record Clients(
        KubernetesAppsClient apps,
        KubernetesCoreClient core
    ) {}

    Clients create();
}
