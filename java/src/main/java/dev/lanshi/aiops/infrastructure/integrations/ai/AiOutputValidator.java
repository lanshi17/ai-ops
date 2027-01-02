package dev.lanshi.aiops.infrastructure.integrations.ai;

import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Strict local validation for untrusted AI diagnosis output
 * (CONTRACT-AI-ADAPTER v1).
 */
public final class AiOutputValidator {

    private static final Pattern ACTION_PATTERN = Pattern.compile(
        "^[a-z][a-z0-9_.-]{0,63}$"
    );
    private static final List<String> REQUIRED_FIELDS = List.of(
        "incident_id",
        "diagnosis",
        "confidence",
        "recommendation",
        "proposed_action",
        "risk_level",
        "require_human",
        "evidence",
        "reasoning_summary"
    );
    private static final List<String> ALLOWED_FIELDS = List.of(
        "incident_id",
        "diagnosis",
        "confidence",
        "recommendation",
        "proposed_action",
        "risk_level",
        "require_human",
        "evidence",
        "reasoning_summary",
        "proposed_params"
    );
    private static final List<String> RISK_LEVELS = List.of(
        "low",
        "medium",
        "high",
        "critical"
    );

    private AiOutputValidator() {}

    public static Map<String, Object> validate(
        Object payload,
        String expectedIncidentId
    ) {
        if (!(payload instanceof Map<?, ?> raw)) {
            throw invalid("AI output must be a JSON object", null);
        }
        var input = new LinkedHashMap<String, Object>();
        raw.forEach((key, value) -> input.put(String.valueOf(key), value));
        var errors = new ArrayList<Map<String, Object>>();
        for (var field : REQUIRED_FIELDS) {
            if (!input.containsKey(field)) {
                addError(errors, field, "Field required");
            }
        }
        for (var key : input.keySet()) {
            if (!ALLOWED_FIELDS.contains(key)) {
                addError(errors, key, "Extra inputs are not permitted");
            }
        }
        var output = new LinkedHashMap<String, Object>();
        output.put(
            "incident_id",
            stringField(input, "incident_id", errors, 1, 128, true)
        );
        output.put(
            "diagnosis",
            stringField(input, "diagnosis", errors, 1, 4000, true)
        );
        output.put("confidence", confidence(input, errors));
        output.put(
            "recommendation",
            stringField(input, "recommendation", errors, 1, 4000, true)
        );
        output.put(
            "proposed_action",
            proposedAction(input, errors)
        );
        output.put("risk_level", riskLevel(input, errors));
        output.put("require_human", requireHuman(input, errors));
        output.put("evidence", evidence(input, errors));
        output.put(
            "reasoning_summary",
            stringField(input, "reasoning_summary", errors, 1, 2000, true)
        );
        if (input.containsKey("proposed_params") && input.get("proposed_params") != null) {
            output.put(
                "proposed_params",
                proposedParams(input.get("proposed_params"), errors)
            );
        }
        if (!errors.isEmpty()) {
            throw invalid(
                "AI output failed local JSON Schema validation",
                Map.of("errors", errors.subList(0, Math.min(10, errors.size())))
            );
        }
        if (expectedIncidentId != null
            && !expectedIncidentId.equals(output.get("incident_id"))) {
            throw invalid(
                "AI output incident_id does not match the requested incident",
                Map.of("expected", expectedIncidentId)
            );
        }
        return output;
    }

    private static String stringField(
        Map<String, Object> input,
        String field,
        List<Map<String, Object>> errors,
        int minLength,
        int maxLength,
        boolean strip
    ) {
        if (!input.containsKey(field)) {
            return null;
        }
        if (!(input.get(field) instanceof String value)) {
            addError(errors, field, "Input should be a valid string");
            return null;
        }
        var text = strip ? value.strip() : value;
        if (strip && text.isEmpty()) {
            addError(errors, field, field + " must not be empty");
            return text;
        }
        int length = text.codePointCount(0, text.length());
        if (length < minLength) {
            addError(errors, field, "String should have at least " + minLength + " characters");
        }
        if (length > maxLength) {
            addError(errors, field, "String should have at most " + maxLength + " characters");
        }
        if (
            strip
                && text.codePoints().anyMatch(codePoint ->
                    codePoint < 32 || codePoint == 127
                )
        ) {
            addError(errors, field, field + " contains a control character");
        }
        return text;
    }

    private static Object confidence(
        Map<String, Object> input,
        List<Map<String, Object>> errors
    ) {
        if (!input.containsKey("confidence")) {
            return null;
        }
        var value = input.get("confidence");
        if (value instanceof Boolean) {
            addError(errors, "confidence", "confidence must be a number, not boolean");
            return null;
        }
        if (!(value instanceof Number number)) {
            addError(errors, "confidence", "confidence must be a number");
            return null;
        }
        double parsed = number.doubleValue();
        if (!Double.isFinite(parsed) || parsed < 0.0 || parsed > 1.0) {
            addError(
                errors,
                "confidence",
                "Input should be greater than or equal to 0 and less than or equal to 1"
            );
        }
        return parsed;
    }

    private static Object proposedAction(
        Map<String, Object> input,
        List<Map<String, Object>> errors
    ) {
        var value = input.get("proposed_action");
        if (!(value instanceof String text)) {
            if (value != null) {
                addError(errors, "proposed_action", "Input should be a valid string");
            }
            return null;
        }
        if (text.isEmpty() || text.length() > 128
            || !ACTION_PATTERN.matcher(text).matches()) {
            addError(
                errors,
                "proposed_action",
                "String should match pattern '^[a-z][a-z0-9_.-]{0,63}$'"
            );
        }
        return text;
    }

    private static Object riskLevel(
        Map<String, Object> input,
        List<Map<String, Object>> errors
    ) {
        var value = input.get("risk_level");
        if (!(value instanceof String text) || !RISK_LEVELS.contains(text)) {
            if (value != null) {
                addError(
                    errors,
                    "risk_level",
                    "Input should be 'low', 'medium', 'high' or 'critical'"
                );
            }
            return null;
        }
        return text;
    }

    private static Object requireHuman(
        Map<String, Object> input,
        List<Map<String, Object>> errors
    ) {
        var value = input.get("require_human");
        if (value != null && !(value instanceof Boolean)) {
            addError(errors, "require_human", "Input should be a valid boolean");
            return null;
        }
        return value;
    }

    private static Object evidence(
        Map<String, Object> input,
        List<Map<String, Object>> errors
    ) {
        if (!input.containsKey("evidence")) {
            return null;
        }
        if (!(input.get("evidence") instanceof List<?> items)) {
            addError(errors, "evidence", "Input should be a valid list");
            return null;
        }
        if (items.size() > 50) {
            addError(errors, "evidence", "List should have at most 50 items");
        }
        var cleaned = new ArrayList<Map<String, Object>>();
        for (int index = 0; index < items.size(); index++) {
            var item = items.get(index);
            if (!(item instanceof Map<?, ?> map)) {
                addError(errors, "evidence." + index, "Input should be a valid dictionary");
                continue;
            }
            var itemMap = new LinkedHashMap<String, Object>();
            map.forEach((key, value) -> itemMap.put(String.valueOf(key), value));
            for (var key : itemMap.keySet()) {
                if (!List.of("kind", "ref").contains(key)) {
                    addError(errors, "evidence." + index + "." + key, "Extra inputs are not permitted");
                }
            }
            var entry = new LinkedHashMap<String, Object>();
            for (var field : List.of("kind", "ref")) {
                var value = itemMap.get(field);
                if (!(value instanceof String text)) {
                    addError(
                        errors,
                        "evidence." + index + "." + field,
                        "Input should be a valid string"
                    );
                    continue;
                }
                var stripped = text.strip();
                int max = field.equals("kind") ? 64 : 512;
                if (stripped.isEmpty() || stripped.length() > max) {
                    addError(
                        errors,
                        "evidence." + index + "." + field,
                        field.equals("kind")
                            ? "String should have between 1 and 64 characters"
                            : "String should have between 1 and 512 characters"
                    );
                }
                if (stripped.codePoints().anyMatch(codePoint ->
                    codePoint < 32 || codePoint == 127
                )) {
                    addError(
                        errors,
                        "evidence." + index + "." + field,
                        "evidence fields must not contain control characters"
                    );
                }
                entry.put(field, stripped);
            }
            cleaned.add(entry);
        }
        return cleaned;
    }

    private static Object proposedParams(
        Object value,
        List<Map<String, Object>> errors
    ) {
        if (!(value instanceof Map<?, ?> map)) {
            addError(
                errors,
                "proposed_params",
                "Input should be a valid dictionary"
            );
            return null;
        }
        var params = new LinkedHashMap<String, Object>();
        map.forEach((key, item) -> params.put(String.valueOf(key), item));
        try {
            return dev.lanshi.aiops.contracts.ContractChecks.jsonMap(
                params,
                "proposed_params",
                32768,
                "proposed_params must not exceed 32 KiB"
            );
        } catch (dev.lanshi.aiops.contracts.ValidationException exception) {
            var violation = exception.errors().getFirst();
            addError(errors, violation.path(), violation.reason());
            return null;
        }
    }

    private static void addError(
        List<Map<String, Object>> errors,
        String path,
        String reason
    ) {
        var error = new LinkedHashMap<String, Object>();
        error.put("path", path);
        error.put("reason", reason);
        errors.add(error);
    }

    private static ApiError invalid(String message, Object details) {
        return new ApiError(ErrorCode.AI_INVALID_OUTPUT, message, details);
    }
}
