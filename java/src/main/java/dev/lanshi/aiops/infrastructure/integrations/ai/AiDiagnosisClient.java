package dev.lanshi.aiops.infrastructure.integrations.ai;

import java.util.Map;

/**
 * Minimal request-diagnosis port shared by OpenClaw HTTP and dsh-pi CLI
 * adapters.
 */
@FunctionalInterface
public interface AiDiagnosisClient {

    Map<String, Object> requestDiagnosis(Map<String, Object> aiInput);
}
