package dev.lanshi.aiops.infrastructure.execution.runners;

import java.util.Map;

/**
 * Port for one Docker container used by DockerRunner.
 */
public interface DockerContainer {

    String id();

    String status();

    String restart(int timeoutSeconds);

    String logs(int tail);

    default Map<String, Object> attributes() {
        return Map.of();
    }
}
