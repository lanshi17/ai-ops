package dev.lanshi.aiops.infrastructure.integrations.approvals;

import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import dev.lanshi.aiops.domain.time.Timestamps;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Normalizes notification-hub action callbacks and direct signed callback
 * payloads into a single envelope contract.
 */
public final class CallbackNormalizer {

    private static final Map<String, String> DECISION_MAP = Map.of(
        "confirm",
        "approve",
        "cancel",
        "reject",
        "approve",
        "approve",
        "reject",
        "reject",
        "takeover",
        "takeover",
        "close",
        "close"
    );

    private CallbackNormalizer() {}

    public static CallbackEnvelope normalize(Object payload) {
        if (!(payload instanceof Map<?, ?> raw)) {
            throw new ApiError(
                ErrorCode.BAD_REQUEST,
                "Callback payload must be a JSON object"
            );
        }
        var map = NotificationTemplates.asMap(raw);
        if ("notify.action".equals(map.get("event"))) {
            return normalizeNotificationAction(map);
        }
        return normalizeDirect(map);
    }

    private static CallbackEnvelope normalizeNotificationAction(
        Map<String, Object> payload
    ) {
        if (!(payload.get("action") instanceof Map<?, ?> rawAction)) {
            throw new ApiError(
                ErrorCode.BAD_REQUEST,
                "notify.action callback is missing action"
            );
        }
        var action = NotificationTemplates.asMap(rawAction);
        var actionIdValue = action.get("id");
        if (
            !(actionIdValue instanceof String actionIdText)
                || actionIdText.isBlank()
        ) {
            throw new ApiError(
                ErrorCode.BAD_REQUEST,
                "notify.action callback is missing action.id"
            );
        }
        var actionId = actionIdText.strip();
        Object rawDecisionValue = action.get("decision");
        if (!NotificationTemplates.isTruthy(rawDecisionValue)) {
            var status = action.get("status");
            if ("confirmed".equals(status)) {
                rawDecisionValue = "confirm";
            } else if ("cancelled".equals(status)) {
                rawDecisionValue = "cancel";
            }
        }
        if (!(rawDecisionValue instanceof String rawDecisionText)) {
            throw new ApiError(
                ErrorCode.BAD_REQUEST,
                "notify.action callback is missing decision"
            );
        }
        var rawDecision = rawDecisionText.strip()
            .toLowerCase(Locale.ROOT);
        var decision = decisionFor(rawDecision);
        Object operatorValue = or(
            or(payload.get("operator"), action.get("operator")),
            "notification-hub-action"
        );
        if (
            !(operatorValue instanceof String operatorText)
                || operatorText.isBlank()
        ) {
            throw new ApiError(
                ErrorCode.BAD_REQUEST,
                "Callback operator is invalid"
            );
        }
        var operator = NotificationTemplates.truncate(
            operatorText.strip(),
            128
        );
        var occurredRaw = or(
            payload.get("timestamp"),
            action.get("decided_at")
        );
        Instant occurredAt = null;
        if (occurredRaw instanceof String timestamp) {
            try {
                occurredAt = Timestamps.parseDatetime(timestamp);
            } catch (IllegalArgumentException exception) {
                throw new ApiError(
                    ErrorCode.BAD_REQUEST,
                    "Callback timestamp is not valid ISO-8601"
                );
            }
        }
        var incidentId = optionalScopedString(
            or(payload.get("incident_id"), action.get("incident_id")),
            "incident_id",
            64
        );
        var approvedAction = optionalScopedString(
            or(payload.get("approved_action"), action.get("approved_action")),
            "approved_action",
            128
        );
        var approvedParamsHash = optionalScopedString(
            or(
                payload.get("approved_params_hash"),
                action.get("approved_params_hash")
            ),
            "approved_params_hash",
            100
        );
        return new CallbackEnvelope(
            actionId,
            rawDecision,
            decision,
            operator,
            incidentId,
            approvedAction,
            approvedParamsHash,
            occurredAt,
            "notification-hub"
        );
    }

    private static CallbackEnvelope normalizeDirect(
        Map<String, Object> payload
    ) {
        var errors = new ArrayList<Map<String, Object>>();
        var incidentId = requiredField(
            payload,
            "incident_id",
            64,
            false,
            errors
        );
        var actionId = requiredField(
            payload,
            "action_id",
            128,
            false,
            errors
        );
        var decision = requiredField(
            payload,
            "decision",
            32,
            true,
            errors
        );
        var approvedAction = optionalField(
            payload,
            "approved_action",
            128,
            errors
        );
        var approvedParamsHash = optionalField(
            payload,
            "approved_params_hash",
            100,
            errors
        );
        var operator = optionalField(
            payload,
            "operator",
            128,
            errors
        );
        Instant occurredAt = null;
        if (
            payload.containsKey("occurred_at")
                && payload.get("occurred_at") != null
        ) {
            var occurredValue = payload.get("occurred_at");
            if (occurredValue instanceof String text) {
                try {
                    occurredAt = Timestamps.parseDatetime(text);
                } catch (IllegalArgumentException exception) {
                    addError(
                        errors,
                        "occurred_at",
                        "Input should be a valid datetime"
                    );
                }
            } else {
                addError(
                    errors,
                    "occurred_at",
                    "Input should be a valid datetime"
                );
            }
        }
        if (!errors.isEmpty()) {
            var details = new LinkedHashMap<String, Object>();
            details.put(
                "errors",
                errors.size() > 8 ? errors.subList(0, 8) : errors
            );
            throw new ApiError(
                ErrorCode.BAD_REQUEST,
                "Callback payload failed schema validation",
                details
            );
        }
        var normalizedDecision = decision.toLowerCase(Locale.ROOT);
        mappedDecision(normalizedDecision);
        var operatorCandidate = NotificationTemplates.isTruthy(operator)
            ? operator
            : "unknown-operator";
        var normalizedOperator = NotificationTemplates.truncate(
            operatorCandidate.strip(),
            128
        );
        if (normalizedOperator.isEmpty()) {
            normalizedOperator = "unknown-operator";
        }
        return new CallbackEnvelope(
            actionId,
            normalizedDecision,
            DECISION_MAP.get(normalizedDecision),
            normalizedOperator,
            incidentId,
            approvedAction,
            approvedParamsHash,
            occurredAt,
            "platform-callback"
        );
    }

    private static String requiredField(
        Map<String, Object> payload,
        String field,
        int maxLength,
        boolean lower,
        List<Map<String, Object>> errors
    ) {
        var value = payload.get(field);
        if (value == null) {
            addError(errors, field, "Field required");
            return null;
        }
        if (!(value instanceof String text)) {
            addError(errors, field, "Input should be a valid string");
            return null;
        }
        var stripped = text.strip();
        if (stripped.isEmpty()) {
            addError(errors, field, field + " must not be empty");
            return null;
        }
        if (stripped.codePointCount(0, stripped.length()) > maxLength) {
            addError(
                errors,
                field,
                "String should have at most " + maxLength + " characters"
            );
            return null;
        }
        return lower ? stripped.toLowerCase(Locale.ROOT) : stripped;
    }

    private static String optionalField(
        Map<String, Object> payload,
        String field,
        int maxLength,
        List<Map<String, Object>> errors
    ) {
        var value = payload.get(field);
        if (value == null) {
            return null;
        }
        if (!(value instanceof String text)) {
            addError(errors, field, "Input should be a valid string");
            return null;
        }
        if (text.codePointCount(0, text.length()) > maxLength) {
            addError(
                errors,
                field,
                "String should have at most " + maxLength + " characters"
            );
            return null;
        }
        return text;
    }

    private static String optionalScopedString(
        Object value,
        String field,
        int maxLength
    ) {
        if (value == null) {
            return null;
        }
        if (!(value instanceof String text)) {
            throw new ApiError(
                ErrorCode.BAD_REQUEST,
                "Callback " + field + " is invalid"
            );
        }
        return NotificationTemplates.truncate(text.strip(), maxLength);
    }

    private static String decisionFor(String rawDecision) {
        return mappedDecision(rawDecision);
    }

    private static String mappedDecision(String rawDecision) {
        var decision = DECISION_MAP.get(rawDecision);
        if (decision == null) {
            throw new ApiError(
                ErrorCode.UNSUPPORTED_DECISION,
                "Unsupported callback decision: " + rawDecision
            );
        }
        return decision;
    }

    private static Object or(Object left, Object right) {
        return NotificationTemplates.isTruthy(left) ? left : right;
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
}
