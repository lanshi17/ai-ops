package dev.lanshi.aiops.infrastructure.integrations.ai;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

class OpenClawAdapterTest {

    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );

    private static Map<String, Object> validOutput(String incidentId) {
        var output = new LinkedHashMap<String, Object>();
        output.put("incident_id", incidentId);
        output.put("diagnosis", "Service is unhealthy after restart");
        output.put("confidence", 0.82);
        output.put(
            "recommendation",
            "Restart the service and verify"
        );
        output.put("proposed_action", "service.restart");
        output.put("risk_level", "medium");
        output.put("require_human", true);
        output.put(
            "evidence",
            List.of(
                Map.of("kind", "log", "ref", "redacted-ref-1")
            )
        );
        output.put(
            "reasoning_summary",
            "Logs show a stale worker."
        );
        return output;
    }

    private static final class FakeTransport implements OpenClawTransport {

        private final List<Request> requests = new ArrayList<>();
        private final List<Response> responses = new ArrayList<>();
        private RuntimeException error;

        @Override
        public Response send(Request request) {
            requests.add(request);
            if (error != null) {
                throw error;
            }
            return responses.removeFirst();
        }
    }

    private static OpenClawClient client(
        FakeTransport transport,
        int maxResponseBytes
    ) {
        return new OpenClawClient(
            "http://openclaw.test",
            "test-openclaw-key",
            "ops-agent",
            "/v1/responses",
            2.0,
            maxResponseBytes,
            transport
        );
    }

    @Test
    void parsesResponsesFixtureAndRedactsOutgoingContext() {
        var transport = new FakeTransport();
        var output = validOutput("INC-2026-ADAPTER");
        var body = new LinkedHashMap<String, Object>();
        body.put(
            "output",
            List.of(
                Map.of(
                    "type",
                    "message",
                    "content",
                    List.of(
                        Map.of(
                            "type",
                            "output_text",
                            "text",
                            CODEC.write(output)
                        )
                    )
                )
            )
        );
        transport.responses.add(
            new OpenClawTransport.Response(
                200,
                CODEC.write(body).getBytes(StandardCharsets.UTF_8)
            )
        );
        var adapter = new OpenClawAdapter(
            client(transport, 65536),
            Settings.fromEnv(Map.of())
        );
        var context = new LinkedHashMap<String, Object>();
        context.put("incident_id", "INC-2026-ADAPTER");
        context.put("source", "alertmanager");
        context.put("service", "payments");
        context.put("target", "node-1");
        context.put("severity", "high");
        context.put(
            "alert",
            Map.of("labels", Map.of("token", "must-not-send"))
        );
        context.put("logs", "password=must-not-send");
        context.put(
            "metrics",
            Map.of("api_key", "must-not-send")
        );
        context.put(
            "remediation_result",
            Map.of("success", false)
        );
        var result = adapter.evaluate(context);
        assertThat(result.output())
            .containsEntry("incident_id", "INC-2026-ADAPTER")
            .containsEntry("risk_level", "medium");
        assertThat(result.output().keySet()).containsExactlyInAnyOrder(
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
        assertThat(transport.requests).hasSize(1);
        var request = transport.requests.getFirst();
        assertThat(request.uri()).hasToString(
            "http://openclaw.test/v1/responses"
        );
        assertThat(request.method()).isEqualTo("POST");
        assertThat(request.headers()).containsEntry(
            "Authorization",
            "Bearer test-openclaw-key"
        );
        @SuppressWarnings("unchecked")
        var requestBody = (Map<String, Object>) CODEC.parse(
            request.body()
        );
        assertThat(requestBody).containsEntry("agent_id", "ops-agent");
        assertThat(request.body()).doesNotContain("must-not-send");
    }

    @Test
    void rejectsInvalidOutputsAndUpstreamFailures() {
        var missingField = validOutput("INC-2026-BAD");
        missingField.remove("recommendation");

        assertThatThrownBy(() ->
            evaluateWith(
                new OpenClawTransport.Response(
                    200,
                    CODEC.write(missingField)
                        .getBytes(StandardCharsets.UTF_8)
                ),
                65536
            )
        )
            .isInstanceOfSatisfying(ApiError.class, error ->
                assertThat(error.code()).isEqualTo(
                    ErrorCode.AI_INVALID_OUTPUT
                )
            );

        assertThatThrownBy(() ->
            evaluateWith(
                new OpenClawTransport.Response(
                    200,
                    "{\"output_text\":\"not-json\"}"
                        .getBytes(StandardCharsets.UTF_8)
                ),
                65536
            )
        )
            .isInstanceOfSatisfying(OpenClawError.class, error ->
                assertThat(error.code()).isEqualTo(
                    "AI_INVALID_OUTPUT"
                )
            );

        assertThatThrownBy(() ->
            evaluateWith(
                new OpenClawTransport.Response(200, new byte[0]),
                65536
            )
        )
            .isInstanceOfSatisfying(OpenClawError.class, error ->
                assertThat(error.code()).isEqualTo(
                    "AI_EMPTY_RESPONSE"
                )
            );

        assertThatThrownBy(() ->
            evaluateWith(
                new OpenClawTransport.Response(
                    503,
                    "{\"error\":\"overloaded\"}"
                        .getBytes(StandardCharsets.UTF_8)
                ),
                65536
            )
        )
            .isInstanceOfSatisfying(OpenClawError.class, error -> {
                assertThat(error.code()).isEqualTo(
                    "AI_UPSTREAM_ERROR"
                );
                assertThat(error.retryable()).isTrue();
            });

        var timeoutTransport = new FakeTransport();
        timeoutTransport.error = new OpenClawTransportException(
            true,
            "timeout",
            new RuntimeException("time")
        );
        assertThatThrownBy(() ->
            new OpenClawAdapter(
                client(timeoutTransport, 65536),
                Settings.fromEnv(Map.of())
            ).diagnose(Map.of("incident_id", "INC-2026-BAD"))
        )
            .isInstanceOfSatisfying(OpenClawError.class, error ->
                assertThat(error.code()).isEqualTo("AI_TIMEOUT")
            );

        assertThatThrownBy(() ->
            evaluateWith(
                new OpenClawTransport.Response(
                    200,
                    ("{" + "x".repeat(1000) + "}")
                        .getBytes(StandardCharsets.UTF_8)
                ),
                100
            )
        )
            .isInstanceOfSatisfying(OpenClawError.class, error ->
                assertThat(error.code()).isEqualTo(
                    "AI_UPSTREAM_ERROR"
                )
            );
    }

    @Test
    void writesDiagnosisWithBearerTokenAndHandlesRejection() {
        var output = validOutput("INC-2026-WRITE");
        var transport = new FakeTransport();
        transport.responses.add(
            new OpenClawTransport.Response(
                200,
                "{\"status\":\"AWAITING_HUMAN\"}"
                    .getBytes(StandardCharsets.UTF_8)
            )
        );
        var adapter = new OpenClawAdapter(
            client(new FakeTransport(), 65536),
            Settings.fromEnv(Map.of())
        );
        var response = adapter.writeDiagnosis(
            "INC-2026-WRITE",
            output,
            "http://api.test",
            "api-token-for-test",
            transport,
            10.0
        );
        assertThat(response).containsEntry(
            "status",
            "AWAITING_HUMAN"
        );
        var request = transport.requests.getFirst();
        assertThat(request.uri()).hasToString(
            "http://api.test/api/v1/incidents/INC-2026-WRITE/ai-diagnosis"
        );
        assertThat(request.headers()).containsEntry(
            "Authorization",
            "Bearer api-token-for-test"
        );
        @SuppressWarnings("unchecked")
        var body = (Map<String, Object>) CODEC.parse(request.body());
        assertThat(body).containsEntry(
            "proposed_action",
            "service.restart"
        );

        var rejected = new FakeTransport();
        rejected.responses.add(
            new OpenClawTransport.Response(
                422,
                "{\"code\":\"AI_INVALID_OUTPUT\",\"message\":\"bad\"}"
                    .getBytes(StandardCharsets.UTF_8)
            )
        );
        assertThatThrownBy(() ->
            adapter.writeDiagnosis(
                "INC-2026-WRITE",
                output,
                "http://api.test",
                "t",
                rejected,
                10.0
            )
        )
            .isInstanceOfSatisfying(OpenClawError.class, error -> {
                assertThat(error.upstreamStatus()).isEqualTo(422);
                assertThat(error.code()).isEqualTo(
                    "AI_UPSTREAM_ERROR"
                );
            });
    }

    private static void evaluateWith(
        OpenClawTransport.Response response,
        int maxResponseBytes
    ) {
        var transport = new FakeTransport();
        transport.responses.add(response);
        new OpenClawAdapter(
            client(transport, maxResponseBytes),
            Settings.fromEnv(Map.of())
        ).diagnose(Map.of("incident_id", "INC-2026-BAD"));
    }
}
