package dev.lanshi.aiops.infrastructure.integrations.ai;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Result of a validated AI diagnosis evaluation.
 */
public record AiDiagnosisResult(
    Map<String, Object> output,
    AiPolicyService.PolicyResult policy,
    Map<String, Object> aiInput
) {

    public Map<String, Object> publicDict() {
        var result = new LinkedHashMap<String, Object>();
        result.put("output", output);
        result.put("policy", policy.metadata());
        return result;
    }
}
