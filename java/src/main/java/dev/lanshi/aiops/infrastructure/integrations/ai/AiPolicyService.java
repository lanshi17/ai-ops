package dev.lanshi.aiops.infrastructure.integrations.ai;

import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.execution.registry.ActionDefinition;
import dev.lanshi.aiops.infrastructure.execution.registry.ActionRegistry;
import dev.lanshi.aiops.infrastructure.execution.registry.ActionSchemaValidator;
import dev.lanshi.aiops.infrastructure.execution.registry.DefaultActionRegistry;
import dev.lanshi.aiops.infrastructure.security.Redactor;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

/**
 * Local risk and whitelist policy applied to untrusted AI recommendations.
 */
@Service
public final class AiPolicyService {

    private static final Map<String, Integer> RISK_ORDER = Map.of(
        "low",
        0,
        "medium",
        1,
        "high",
        2,
        "critical",
        3
    );

    private final ActionRegistry registry;

    @Autowired
    public AiPolicyService(Settings settings) {
        this(DefaultActionRegistry.build());
    }

    public AiPolicyService(ActionRegistry registry) {
        this.registry = registry;
    }

    public record PolicyResult(
        Map<String, Object> output,
        String riskLevel,
        boolean requireHuman,
        boolean autoExecutable,
        ActionDefinition action,
        List<String> reasons,
        String aiRiskLevel,
        boolean aiRequireHuman
    ) {

        public Map<String, Object> metadata() {
            var map = new LinkedHashMap<String, Object>();
            map.put("risk_level", riskLevel);
            map.put("require_human", requireHuman);
            map.put("auto_executable", autoExecutable);
            map.put("ai_risk_level", aiRiskLevel);
            map.put("ai_require_human", aiRequireHuman);
            map.put("action_risk_level", action.riskLevel());
            map.put("action_requires_human", action.requiresHuman());
            map.put("action_auto_execute", action.autoExecute());
            map.put("reasons", List.copyOf(reasons));
            return map;
        }
    }

    public PolicyResult review(
        Map<String, Object> payload,
        String expectedIncidentId
    ) {
        var validated = AiOutputValidator.validate(payload, expectedIncidentId);
        validated = redactMap(validated);
        var proposedAction = String.valueOf(validated.get("proposed_action"));
        var action = registry
            .get(proposedAction)
            .orElseThrow(() -> new ApiError(
                ErrorCode.AI_UNKNOWN_ACTION,
                "AI proposed an action that is not in the local action registry",
                Map.of("proposed_action", proposedAction)
            ));
        if (validated.get("proposed_params") != null) {
            @SuppressWarnings("unchecked")
            var params = (Map<String, Object>) validated.get("proposed_params");
            var violations = ActionSchemaValidator.validate(
                action.schema(),
                params
            );
            if (!violations.isEmpty()) {
                var first = violations.getFirst();
                throw new ApiError(
                    ErrorCode.AI_INVALID_OUTPUT,
                    "AI proposed_params failed local Action schema validation",
                    Map.of(
                        "path",
                        first.path(),
                        "reason",
                        truncate(first.reason(), 300)
                    )
                );
            }
        }
        var reasons = new ArrayList<String>();
        var aiRisk = String.valueOf(validated.get("risk_level"));
        var actionRisk = action.riskLevel();
        var finalRisk = RISK_ORDER.get(aiRisk) >= RISK_ORDER.get(actionRisk)
            ? aiRisk
            : actionRisk;
        if (!finalRisk.equals(aiRisk)) {
            reasons.add("local action policy escalated risk_level");
        } else if (actionRisk.equals(aiRisk)) {
            reasons.add("local action policy confirmed risk_level");
        }
        var aiRequireHuman = Boolean.TRUE.equals(validated.get("require_human"));
        var requireHuman = aiRequireHuman
            || action.requiresHuman()
            || !finalRisk.equals("low")
            || !action.autoExecute();
        if (requireHuman && !aiRequireHuman) {
            reasons.add("local policy requires human approval");
        }
        if (action.requiresHuman()) {
            reasons.add("action registry marks requires_human");
        }
        var autoExecutable = finalRisk.equals("low")
            && !requireHuman
            && action.autoExecute()
            && !action.requiresHuman();
        if (!autoExecutable) {
            reasons.add("action is not auto-executable without human approval");
        }
        validated.put("risk_level", finalRisk);
        validated.put("require_human", requireHuman);
        return new PolicyResult(
            validated,
            finalRisk,
            requireHuman,
            autoExecutable,
            action,
            List.copyOf(reasons),
            aiRisk,
            aiRequireHuman
        );
    }

    public boolean isTrulyParameterless(String actionName) {
        if (actionName == null || actionName.isEmpty()) {
            return false;
        }
        return registry.get(actionName).map(definition -> {
            var schema = definition.schema();
            var required = schema.get("required");
            var properties = schema.get("properties");
            boolean noRequired = required == null
                || (required instanceof java.util.Collection<?> items
                    && items.isEmpty());
            boolean noProperties = properties instanceof Map<?, ?> map
                && map.isEmpty();
            return noRequired && noProperties;
        }).orElse(false);
    }

    private static Map<String, Object> redactMap(Map<String, Object> value) {
        var redacted = Redactor.redactData(value);
        if (redacted instanceof Map<?, ?> map) {
            var result = new LinkedHashMap<String, Object>();
            map.forEach((key, item) -> result.put(String.valueOf(key), item));
            return result;
        }
        return Map.of();
    }

    private static String truncate(String value, int maxLength) {
        return value.length() <= maxLength
            ? value
            : value.substring(0, maxLength);
    }
}
