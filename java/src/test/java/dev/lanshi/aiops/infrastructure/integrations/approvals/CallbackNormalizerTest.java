package dev.lanshi.aiops.infrastructure.integrations.approvals;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class CallbackNormalizerTest {

    private static Map<String, Object> actionPayload(
        String actionId,
        String decision,
        String status
    ) {
        var action = new LinkedHashMap<String, Object>();
        action.put("id", actionId);
        if (decision != null) {
            action.put("decision", decision);
        }
        if (status != null) {
            action.put("status", status);
        }
        var payload = new LinkedHashMap<String, Object>();
        payload.put("event", "notify.action");
        payload.put("action", action);
        return payload;
    }

    @Test
    void normalizesNotificationActionStatusesDecisionsAndTimestamp() {
        var envelope = CallbackNormalizer.normalize(
            actionPayload("notify-1", null, "confirmed")
        );
        assertThat(envelope.actionId()).isEqualTo("notify-1");
        assertThat(envelope.rawDecision()).isEqualTo("confirm");
        assertThat(envelope.decision()).isEqualTo("approve");
        assertThat(envelope.operator()).isEqualTo("notification-hub-action");
        assertThat(envelope.source()).isEqualTo("notification-hub");
        assertThat(envelope.incidentId()).isNull();

        var payload = actionPayload("notify-cancel", "cancel", null);
        payload.put("operator", "  human-1  ");
        payload.put("timestamp", "2026-12-21T00:01:00Z");
        payload.put("approved_action", "  service.restart  ");
        payload.put(
            "approved_params_hash",
            "sha256:" + "a".repeat(64)
        );
        var cancel = CallbackNormalizer.normalize(payload);
        assertThat(cancel.rawDecision()).isEqualTo("cancel");
        assertThat(cancel.decision()).isEqualTo("reject");
        assertThat(cancel.operator()).isEqualTo("human-1");
        assertThat(cancel.occurredAt())
            .isEqualTo(Instant.parse("2026-12-21T00:01:00Z"));
        assertThat(cancel.approvedAction()).isEqualTo("service.restart");
        assertThat(cancel.approvedParamsHash())
            .isEqualTo("sha256:" + "a".repeat(64));
    }

    @Test
    void rejectsInvalidNotificationActionPayloads() {
        assertThatThrownBy(() -> CallbackNormalizer.normalize("not-an-object"))
            .isInstanceOfSatisfying(ApiError.class, error -> {
                assertThat(error.code()).isEqualTo(ErrorCode.BAD_REQUEST);
                assertThat(error.getMessage())
                    .isEqualTo("Callback payload must be a JSON object");
            });
        assertThatThrownBy(() ->
            CallbackNormalizer.normalize(
                actionPayload("notify-1", "delete_everything", null)
            )
        ).isInstanceOfSatisfying(ApiError.class, error ->
            assertThat(error.code()).isEqualTo(ErrorCode.UNSUPPORTED_DECISION)
        );
        assertThatThrownBy(() ->
            CallbackNormalizer.normalize(
                Map.of("event", "notify.action", "action", Map.of())
            )
        ).isInstanceOfSatisfying(ApiError.class, error -> {
            assertThat(error.code()).isEqualTo(ErrorCode.BAD_REQUEST);
            assertThat(error.getMessage())
                .isEqualTo("notify.action callback is missing action.id");
        });
        var badTime = actionPayload("notify-binding", "confirm", null);
        badTime.put("timestamp", "not-a-timestamp");
        assertThatThrownBy(() -> CallbackNormalizer.normalize(badTime))
            .isInstanceOfSatisfying(ApiError.class, error -> {
                assertThat(error.code()).isEqualTo(ErrorCode.BAD_REQUEST);
                assertThat(error.getMessage())
                    .isEqualTo("Callback timestamp is not valid ISO-8601");
            });
        var badBinding = actionPayload("notify-binding", "confirm", null);
        badBinding.put("incident_id", 42);
        assertThatThrownBy(() -> CallbackNormalizer.normalize(badBinding))
            .isInstanceOfSatisfying(ApiError.class, error ->
                assertThat(error.getMessage())
                    .isEqualTo("Callback incident_id is invalid")
            );
    }

    @Test
    void normalizesDirectSignedCallbackAndReportsValidationErrors() {
        var payload = new LinkedHashMap<String, Object>();
        payload.put("incident_id", "INC-2026-DIRECT");
        payload.put("action_id", "apr-direct");
        payload.put("decision", " APPROVE ");
        payload.put("approved_action", "service.restart");
        payload.put("approved_params_hash", "sha256:unbound");
        payload.put("operator", "human-direct");
        payload.put("occurred_at", "2026-12-21T07:10:00Z");
        var envelope = CallbackNormalizer.normalize(payload);
        assertThat(envelope.source()).isEqualTo("platform-callback");
        assertThat(envelope.decision()).isEqualTo("approve");
        assertThat(envelope.rawDecision()).isEqualTo("approve");
        assertThat(envelope.operator()).isEqualTo("human-direct");
        assertThat(envelope.occurredAt())
            .isEqualTo(Instant.parse("2026-12-21T07:10:00Z"));
        assertThat(envelope.approvedParamsHash()).isEqualTo("sha256:unbound");

        var missingOperator = new LinkedHashMap<>(payload);
        missingOperator.remove("operator");
        missingOperator.put("decision", "takeover");
        assertThat(CallbackNormalizer.normalize(missingOperator).operator())
            .isEqualTo("unknown-operator");
        var closePayload = new LinkedHashMap<>(payload);
        closePayload.put("decision", "close");
        assertThat(CallbackNormalizer.normalize(closePayload).decision())
            .isEqualTo("close");

        var invalid = new LinkedHashMap<String, Object>();
        invalid.put("incident_id", "   ");
        invalid.put("action_id", 7);
        invalid.put("decision", "approve");
        invalid.put("occurred_at", "not-a-date");
        assertThatThrownBy(() -> CallbackNormalizer.normalize(invalid))
            .isInstanceOfSatisfying(ApiError.class, error -> {
                assertThat(error.code()).isEqualTo(ErrorCode.BAD_REQUEST);
                assertThat(error.getMessage())
                    .isEqualTo(
                        "Callback payload failed schema validation"
                    );
                @SuppressWarnings("unchecked")
                var details = (Map<String, Object>) error.details();
                @SuppressWarnings("unchecked")
                var errors = (List<Map<String, Object>>) details.get(
                    "errors"
                );
                assertThat(errors)
                    .extracting(item -> item.get("path"))
                    .contains(
                        "incident_id",
                        "action_id",
                        "occurred_at"
                    );
            });
    }
}
