package dev.lanshi.aiops.infrastructure.integrations.ai;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import dev.lanshi.aiops.infrastructure.config.Settings;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class AiPolicyServiceTest {

    private static Map<String, Object> payload(String incidentId, Object... overrides) {
        var body = new LinkedHashMap<String, Object>();
        body.put("incident_id", incidentId);
        body.put("diagnosis", "Service is unhealthy after restart");
        body.put("confidence", 0.82);
        body.put("recommendation", "Restart the service and verify");
        body.put("proposed_action", "service.restart");
        body.put("risk_level", "medium");
        body.put("require_human", true);
        body.put("evidence", List.of(Map.of("kind", "log", "ref", "redacted-ref-1")));
        body.put("reasoning_summary", "Logs show a stale worker.");
        for (int index = 0; index < overrides.length; index += 2) {
            var key = String.valueOf(overrides[index]);
            if (overrides[index + 1] == null) {
                body.remove(key);
            } else {
                body.put(key, overrides[index + 1]);
            }
        }
        return body;
    }

    private static ApiError rejected(
        AiPolicyService service,
        Map<String, Object> payload,
        String incidentId
    ) {
        try {
            service.review(payload, incidentId);
        } catch (ApiError error) {
            return error;
        }
        throw new AssertionError("expected ApiError");
    }

    @Test
    void validatesSchemaAndRejectsUntrustedVariants() {
        var service = new AiPolicyService(Settings.fromEnv(Map.of()));
        var valid = AiOutputValidator.validate(
            payload("INC-2026-000001"),
            "INC-2026-000001"
        );
        assertThat(valid.get("proposed_action")).isEqualTo("service.restart");
        assertThat(valid.get("confidence")).isEqualTo(0.82);
        assertThat(valid).doesNotContainKey("proposed_params");

        List<Map<String, Object>> invalidCases = List.of(
            payload("INC-2026-000001", "diagnosis", null),
            payload("INC-2026-000001", "extra", "not-allowed"),
            payload("INC-2026-000001", "confidence", 1.5),
            payload("INC-2026-000001", "confidence", "0.5"),
            payload("INC-2026-000001", "confidence", true),
            payload("INC-2026-000001", "require_human", "true"),
            payload("INC-2026-000001", "evidence", List.of(Map.of("kind", "log"))),
            payload(
                "INC-2026-000001",
                "evidence",
                List.of(Map.of("kind", "log", "ref", "   "))
            ),
            payload("INC-2026-000001", "evidence", "not-a-list"),
            payload("INC-2026-000001", "risk_level", "severe"),
            payload("INC-2026-000001", "proposed_action", "Shell; rm -rf /")
        );
        for (var invalid : invalidCases) {
            var error = rejected(service, invalid, "INC-2026-000001");
            assertThat(error.code()).isEqualTo(ErrorCode.AI_INVALID_OUTPUT);
            assertThat(error.statusCode()).isEqualTo(422);
        }
        var mismatch = rejected(
            service,
            payload("INC-other"),
            "INC-2026-000001"
        );
        assertThat(mismatch.code()).isEqualTo(ErrorCode.AI_INVALID_OUTPUT);
        assertThat(mismatch.getMessage())
            .isEqualTo("AI output incident_id does not match the requested incident");
    }

    @Test
    void localPolicyEscalatesRiskAndRejectsUnknownActions() {
        var service = new AiPolicyService(Settings.fromEnv(Map.of()));
        var lowReadOnly = service.review(
            payload(
                "INC-1",
                "proposed_action",
                "service.status",
                "risk_level",
                "low",
                "require_human",
                false
            ),
            "INC-1"
        );
        assertThat(lowReadOnly.riskLevel()).isEqualTo("low");
        assertThat(lowReadOnly.requireHuman()).isFalse();
        assertThat(lowReadOnly.autoExecutable()).isTrue();
        assertThat(lowReadOnly.output().get("risk_level")).isEqualTo("low");

        var escalated = service.review(
            payload(
                "INC-1",
                "proposed_action",
                "service.restart",
                "risk_level",
                "low",
                "require_human",
                false
            ),
            "INC-1"
        );
        assertThat(escalated.riskLevel()).isEqualTo("medium");
        assertThat(escalated.requireHuman()).isTrue();
        assertThat(escalated.autoExecutable()).isFalse();
        assertThat(escalated.output().get("risk_level")).isEqualTo("medium");
        assertThat(escalated.output().get("require_human")).isEqualTo(true);
        assertThat(escalated.metadata().get("reasons")).isNotNull();

        var critical = service.review(
            payload(
                "INC-1",
                "proposed_action",
                "deploy.run",
                "risk_level",
                "low",
                "require_human",
                false
            ),
            "INC-1"
        );
        assertThat(critical.riskLevel()).isEqualTo("high");
        assertThat(critical.requireHuman()).isTrue();

        var unknown = rejected(
            service,
            payload("INC-1", "proposed_action", "shell.exec"),
            "INC-1"
        );
        assertThat(unknown.code()).isEqualTo(ErrorCode.AI_UNKNOWN_ACTION);

        var invalidConfidence = rejected(
            service,
            payload("INC-1", "confidence", -1),
            "INC-1"
        );
        assertThat(invalidConfidence.code()).isEqualTo(ErrorCode.AI_INVALID_OUTPUT);

        var redacted = service.review(
            payload(
                "INC-1",
                "diagnosis",
                "failed with token=must-not-persist",
                "recommendation",
                "rotate password=hunter2",
                "proposed_action",
                "service.status",
                "risk_level",
                "low",
                "require_human",
                false
            ),
            "INC-1"
        );
        assertThat(String.valueOf(redacted.output()))
            .doesNotContain("must-not-persist")
            .doesNotContain("hunter2")
            .contains("REDACTED");
    }

    @Test
    void validatesProposedParamsAgainstActionSchema() {
        var service = new AiPolicyService(Settings.fromEnv(Map.of()));
        var valid = service.review(
            payload(
                "INC-1",
                "proposed_params",
                Map.of("service", "payments")
            ),
            "INC-1"
        );
        assertThat(valid.output().get("proposed_params"))
            .isEqualTo(Map.of("service", "payments"));
        var invalid = rejected(
            service,
            payload(
                "INC-1",
                "proposed_params",
                Map.of("service", "bad value; rm -rf /")
            ),
            "INC-1"
        );
        assertThat(invalid.code()).isEqualTo(ErrorCode.AI_INVALID_OUTPUT);
        assertThat(invalid.getMessage())
            .isEqualTo("AI proposed_params failed local Action schema validation");
        var missing = rejected(
            service,
            payload("INC-1", "proposed_params", Map.of("other", "x")),
            "INC-1"
        );
        assertThat(missing.code()).isEqualTo(ErrorCode.AI_INVALID_OUTPUT);
        assertThat(missing).hasMessageContaining(
            "AI proposed_params failed local Action schema validation"
        );
    }

    @Test
    void rejectsControlCharactersAndAvoidsDuplicateBlankFieldErrors() {
        var service = new AiPolicyService(Settings.fromEnv(Map.of()));
        var control = rejected(
            service,
            payload(
                "INC-2026-000001",
                "diagnosis",
                "bad\u0000direction"
            ),
            "INC-2026-000001"
        );
        assertThat(control.code()).isEqualTo(
            ErrorCode.AI_INVALID_OUTPUT
        );
        @SuppressWarnings("unchecked")
        var details = (Map<String, Object>) control.details();
        @SuppressWarnings("unchecked")
        var errors = (List<Map<String, Object>>) details.get("errors");
        assertThat(errors)
            .extracting(item -> String.valueOf(item.get("reason")))
            .contains("diagnosis contains a control character");

        var blank = rejected(
            service,
            payload(
                "INC-2026-000001",
                "diagnosis",
                "   "
            ),
            "INC-2026-000001"
        );
        @SuppressWarnings("unchecked")
        var blankDetails = (Map<String, Object>) blank.details();
        @SuppressWarnings("unchecked")
        var blankErrors = (List<Map<String, Object>>) blankDetails.get(
            "errors"
        );
        assertThat(
            blankErrors.stream()
                .filter(item ->
                    "diagnosis".equals(item.get("path"))
                )
                .map(item -> String.valueOf(item.get("reason")))
                .toList()
        ).containsExactly("diagnosis must not be empty");
    }
}
