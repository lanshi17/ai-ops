package dev.lanshi.aiops.infrastructure.execution.runners;

/**
 * Lazily creates a Docker client.
 */
@FunctionalInterface
public interface DockerClientFactory {

    DockerClient create();
}
