package dev.lanshi.aiops.infrastructure.integrations.ai;

import java.util.Map;

/**
 * Sends a diagnosis or approval notification after an Agent evaluation.
 */
@FunctionalInterface
public interface DshPiNotifier {

    Map<String, Object> send(
        Map<String, Object> incident,
        Map<String, Object> output,
        Map<String, Object> approval
    );
}
