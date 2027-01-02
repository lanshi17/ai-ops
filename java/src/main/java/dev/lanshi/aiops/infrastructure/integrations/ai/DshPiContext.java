package dev.lanshi.aiops.infrastructure.integrations.ai;

import dev.lanshi.aiops.infrastructure.security.Redactor;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Builds bounded incident context for the local dsh-pi diagnosis adapter.
 */
public final class DshPiContext {

    public static final int MAX_CONVERSATION_HISTORY_ROUNDS = 5;

    private DshPiContext() {}

    public static Map<String, Object> buildIncidentContext(
        Map<String, Object> incident
    ) {
        var guidance = incident.get("triage_guidance");
        var context = new LinkedHashMap<String, Object>();
        context.put("incident_id", incident.get("incident_id"));
        context.put("source", incident.getOrDefault("source", ""));
        context.put("service", incident.getOrDefault("service", ""));
        context.put("target", incident.getOrDefault("target", ""));
        context.put("severity", incident.getOrDefault("severity", ""));
        context.put(
            "alert",
            truthy(incident.get("alert"))
                ? incident.get("alert")
                : Map.of()
        );
        context.put("logs", "");
        context.put(
            "metrics",
            truthy(incident.get("metrics"))
                ? incident.get("metrics")
                : Map.of()
        );
        var remediation = new LinkedHashMap<String, Object>();
        remediation.put("status", incident.get("status"));
        context.put("remediation_result", remediation);
        context.put(
            "operator_guidance",
            guidance instanceof Map<?, ?> guidanceMap
                ? guidanceMap.containsKey("guidance")
                    ? guidanceMap.get("guidance")
                    : ""
                : ""
        );
        var history = boundedConversationHistory(guidance);
        if (!history.isEmpty()) {
            context.put(
                "diagnostic_context",
                Map.of("conversation_history", history)
            );
        }
        return context;
    }

    public static List<Map<String, Object>> boundedConversationHistory(
        Object guidance
    ) {
        if (!(guidance instanceof Map<?, ?> guidanceMap)) {
            return List.of();
        }
        var raw = guidanceMap.get("history");
        if (!(raw instanceof List<?> items)) {
            return List.of();
        }
        int from = Math.max(0, items.size() - MAX_CONVERSATION_HISTORY_ROUNDS);
        var history = new ArrayList<Map<String, Object>>();
        for (int index = from; index < items.size(); index++) {
            if (!(items.get(index) instanceof Map<?, ?> item)) {
                continue;
            }
            var diagnosis = item.get("ai_diagnosis");
            var entry = new LinkedHashMap<String, Object>();
            entry.put(
                "guidance",
                Redactor.redactText(
                    stringOrEmpty(item.get("guidance")),
                    2000
                )
            );
            entry.put(
                "operator",
                Redactor.redactText(
                    stringOrEmpty(item.get("operator")),
                    128
                )
            );
            entry.put(
                "request_id",
                Redactor.redactText(
                    stringOrEmpty(item.get("request_id")),
                    128
                )
            );
            entry.put("requested_at", item.get("requested_at"));
            entry.put("previous_status", item.get("previous_status"));
            entry.put(
                "ai_diagnosis",
                diagnosis instanceof Map<?, ?>
                    ? Redactor.redactData(diagnosis, 1000, 8, 40)
                    : Map.of()
            );
            history.add(entry);
        }
        return List.copyOf(history);
    }

    private static String stringOrEmpty(Object value) {
        if (!truthy(value)) {
            return "";
        }
        return String.valueOf(value);
    }

    private static boolean truthy(Object value) {
        if (value == null) {
            return false;
        }
        if (value instanceof Boolean bool) {
            return bool;
        }
        if (value instanceof String text) {
            return !text.isEmpty();
        }
        if (value instanceof Number number) {
            return number.doubleValue() != 0.0;
        }
        if (value instanceof java.util.Collection<?> collection) {
            return !collection.isEmpty();
        }
        if (value instanceof Map<?, ?> map) {
            return !map.isEmpty();
        }
        return true;
    }
}
