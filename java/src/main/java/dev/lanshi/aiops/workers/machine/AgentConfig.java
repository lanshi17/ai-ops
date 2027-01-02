package dev.lanshi.aiops.workers.machine;

import java.nio.file.Path;

/**
 * Immutable machine agent runtime configuration.
 */
public record AgentConfig(
    String machineId,
    String apiUrl,
    String tokenEnv,
    Path manifestPath,
    Path policyPath,
    Path machineRegistry,
    double reportInterval,
    double heartbeatInterval,
    double requestTimeout,
    Path hostCatalogPath
) {

    public AgentConfig {
        if (
            machineId == null
                || !MachineHeartbeatClient.MACHINE_ID_PATTERN
                    .matcher(machineId)
                    .matches()
        ) {
            throw new AgentConfigException(
                "machine_id is required and must match ^[a-z0-9][a-z0-9_.-]{0,63}$"
            );
        }
        if (
            apiUrl == null
                || !(apiUrl.startsWith("http://")
                    || apiUrl.startsWith("https://"))
        ) {
            throw new AgentConfigException(
                "AIOPS_INCIDENT_API_URL or --api-url is required"
            );
        }
        if (tokenEnv == null || tokenEnv.isBlank()) {
            throw new AgentConfigException(
                "--api-token-env must be non-empty"
            );
        }
        if (
            !Double.isFinite(reportInterval)
                || reportInterval <= 0
                || !Double.isFinite(heartbeatInterval)
                || heartbeatInterval <= 0
                || !Double.isFinite(requestTimeout)
                || requestTimeout <= 0
        ) {
            throw new AgentConfigException(
                "agent interval and timeout must be positive numbers"
            );
        }
    }

    public AgentConfig(
        String machineId,
        String apiUrl,
        String tokenEnv,
        Path manifestPath,
        Path policyPath,
        Path machineRegistry,
        double reportInterval,
        double heartbeatInterval,
        double requestTimeout
    ) {
        this(
            machineId,
            apiUrl,
            tokenEnv,
            manifestPath,
            policyPath,
            machineRegistry,
            reportInterval,
            heartbeatInterval,
            requestTimeout,
            null
        );
    }
}
