package dev.lanshi.aiops.infrastructure.execution.runners;

/**
 * Port for a Docker daemon client.
 */
@FunctionalInterface
public interface DockerClient {

    DockerContainer getContainer(String name);
}
