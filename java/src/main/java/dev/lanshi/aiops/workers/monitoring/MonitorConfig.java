package dev.lanshi.aiops.workers.monitoring;

import java.util.List;

/**
 * Immutable read-only monitoring collector configuration.
 */
public record MonitorConfig(
    String registryPath,
    String apiUrl,
    String tokenEnv,
    double interval,
    double attackInterval,
    double timeout,
    int windowDays,
    List<String> machineIds,
    boolean includeResources,
    boolean includeAttacks
) {

    public MonitorConfig {
        machineIds = machineIds == null
            ? List.of()
            : List.copyOf(machineIds);
    }
}
