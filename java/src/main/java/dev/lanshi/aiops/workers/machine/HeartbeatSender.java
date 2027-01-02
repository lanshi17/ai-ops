package dev.lanshi.aiops.workers.machine;

import java.util.Map;

/**
 * Sends one machine heartbeat to the Incident API.
 */
@FunctionalInterface
public interface HeartbeatSender {

    Map<String, Object> send(
        String machineId,
        String apiUrl,
        String token,
        double timeout
    );
}
