package dev.lanshi.aiops.infrastructure.integrations.ai;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

class AiInputBuilderTest {

    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );

    @Test
    void redactsSensitiveContentAndPreservesSafeFields() {
        var context = new LinkedHashMap<String, Object>();
        context.put("incident_id", "INC-2026-REACT");
        context.put("source", "alertmanager");
        context.put("service", "payments");
        context.put("target", "node-1");
        context.put("severity", "high");
        context.put("alert", Map.of(
            "alert_name",
            "HighErrorRate",
            "labels",
            Map.of(
                "token",
                "secret-label-value",
                "service",
                "payments"
            )
        ));
        context.put(
            "logs",
            "Authorization: Bearer abcdef123456 password=hunter2 visible line"
        );
        context.put(
            "metrics",
            Map.of("api_key", "sk-live-secret", "latency_ms", 420)
        );
        context.put(
            "remediation_result",
            Map.of(
                "error",
                "token=supersecretvalue",
                "success",
                false
            )
        );
        var safe = AiInputBuilder.build(context);
        var serialized = CODEC.write(safe);
        for (var secret : new String[] {
            "secret-label-value",
            "abcdef123456",
            "hunter2",
            "sk-live-secret",
            "supersecretvalue"
        }) {
            assertThat(serialized).doesNotContain(secret);
        }
        assertThat(safe).containsEntry("incident_id", "INC-2026-REACT");
        assertThat(String.valueOf(safe.get("logs")))
            .contains("visible line");
        @SuppressWarnings("unchecked")
        var metrics = (Map<String, Object>) safe.get("metrics");
        assertThat(metrics).containsEntry("latency_ms", 420);
    }

    @Test
    void rejectsUnknownFieldsMissingIncidentIdAndRedactsGuidance() {
        assertThatThrownBy(() ->
            AiInputBuilder.build(
                Map.of(
                    "incident_id",
                    "INC-1",
                    "unknown_field",
                    "x"
                )
            )
        )
            .isInstanceOfSatisfying(ApiError.class, error -> {
                assertThat(error.code()).isEqualTo(
                    ErrorCode.VALIDATION_ERROR
                );
                assertThat(error.getMessage()).contains(
                    "Unknown AI context fields"
                );
                @SuppressWarnings("unchecked")
                var details = (Map<String, Object>) error.details();
                assertThat((java.util.List<String>) details.get("unknown"))
                    .contains("unknown_field");
            });

        assertThatThrownBy(() ->
            AiInputBuilder.build(Map.of("service", "missing-id"))
        )
            .isInstanceOfSatisfying(ApiError.class, error ->
                assertThat(error.code()).isEqualTo(
                    ErrorCode.VALIDATION_ERROR
                )
            );

        var safe = AiInputBuilder.build(
            Map.of(
                "incident_id",
                "INC-2026-GUIDE-AI",
                "operator_guidance",
                "use token=supersecretvalue and inspect logs"
            )
        );
        var guidance = String.valueOf(
            safe.get("operator_guidance")
        );
        assertThat(guidance)
            .doesNotContain("supersecretvalue")
            .contains("[REDACTED]");
    }
}
