package dev.lanshi.aiops.infrastructure.integrations.ai;

import static org.assertj.core.api.Assertions.assertThat;

import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

class DshPiCliTest {

    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );

    private static final class FakeApiTransport
        implements OpenClawTransport {

        final List<Request> requests = new ArrayList<>();
        final List<Response> responses = new ArrayList<>();
        RuntimeException error;

        @Override
        public Response send(Request request) {
            requests.add(request);
            if (error != null) {
                throw error;
            }
            return responses.removeFirst();
        }
    }

    private record RunResult(int code, String stdout, String stderr) {}

    private static RunResult run(
        String[] args,
        String stdin,
        Settings settings,
        AiDiagnosisClient client,
        OpenClawTransport apiTransport,
        DshPiNotifier notifier
    ) {
        var stdout = new ByteArrayOutputStream();
        var stderr = new ByteArrayOutputStream();
        var code = DshPiCli.run(
            args,
            new ByteArrayInputStream(stdin.getBytes(StandardCharsets.UTF_8)),
            new PrintStream(stdout, true, StandardCharsets.UTF_8),
            new PrintStream(stderr, true, StandardCharsets.UTF_8),
            settings,
            null,
            client,
            apiTransport,
            notifier
        );
        return new RunResult(
            code,
            stdout.toString(StandardCharsets.UTF_8),
            stderr.toString(StandardCharsets.UTF_8)
        );
    }

    private static String contextJson(String incidentId) {
        var context = new LinkedHashMap<String, Object>();
        context.put("incident_id", incidentId);
        context.put("source", "alertmanager");
        context.put("service", "payments");
        context.put("target", "node-1");
        context.put("severity", "high");
        context.put("alert", Map.of("alert_name", "HighErrorRate"));
        return CODEC.write(context);
    }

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
            List.of(Map.of("kind", "log", "ref", "redacted-ref-1"))
        );
        output.put("reasoning_summary", "Logs show a stale worker.");
        return output;
    }

    private static OpenClawTransport.Response json(int status, Object value) {
        return new OpenClawTransport.Response(
            status,
            CODEC.write(value).getBytes(StandardCharsets.UTF_8)
        );
    }

    private static Map<String, Object> incident(String status) {
        var incident = new LinkedHashMap<String, Object>();
        incident.put("incident_id", "INC-2026-DSH001");
        incident.put("status", status);
        incident.put("source", "alertmanager");
        incident.put("service", "payments");
        incident.put("target", "node-1");
        incident.put("severity", "high");
        incident.put("alert", Map.of("alert_name", "HighErrorRate"));
        return incident;
    }

    @Test
    void noWriteInputModeReturnsDiagnosisAndPolicy() {
        var result = run(
            new String[] {"--no-write"},
            contextJson("INC-2026-DSH001"),
            Settings.fromEnv(Map.of()),
            input -> validOutput(String.valueOf(input.get("incident_id"))),
            null,
            null
        );
        assertThat(result.code()).isZero();
        assertThat(result.stderr()).isEmpty();
        var printed = CODEC.readMap(result.stdout());
        assertThat(printed)
            .containsEntry("written", false)
            .doesNotContainKeys("write", "notification");
        @SuppressWarnings("unchecked")
        var diagnosis = (Map<String, Object>) printed.get("diagnosis");
        assertThat(diagnosis).containsEntry(
            "incident_id",
            "INC-2026-DSH001"
        );
        @SuppressWarnings("unchecked")
        var policy = (Map<String, Object>) printed.get("policy");
        assertThat(policy)
            .containsEntry("risk_level", "medium")
            .containsEntry("require_human", true);
    }

    @Test
    void incidentModeAdvancesWritesDiagnosisAndNotifies() {
        var transport = new FakeApiTransport();
        transport.responses.add(json(200, incident("RECEIVED")));
        transport.responses.add(json(200, incident("RECEIVED")));
        transport.responses.add(json(200, Map.of()));
        transport.responses.add(json(200, Map.of()));
        var written = new LinkedHashMap<String, Object>();
        written.put("incident_id", "INC-2026-DSH001");
        written.put("next_status", "AWAITING_HUMAN");
        written.put("approval", Map.of("approval_id", "apr-test-1"));
        transport.responses.add(json(200, written));
        var notified = new AtomicReference<Map<String, Object>>();
        var notificationCalls = new ArrayList<Map<String, Object>>();
        var result = run(
            new String[] {
                "--incident",
                "INC-2026-DSH001",
                "--api-url",
                "http://api.test",
                "--api-token",
                "service-token-for-test",
                "--advance",
                "--notify"
            },
            "",
            Settings.fromEnv(Map.of()),
            input -> validOutput(String.valueOf(input.get("incident_id"))),
            transport,
            (incident, output, approval) -> {
                notified.set(approval);
                notificationCalls.add(
                    Map.of("approval", approval == null ? Map.of() : approval)
                );
                var response = new LinkedHashMap<String, Object>();
                response.put("accepted", true);
                response.put("delivered", true);
                response.put("request_id", "req-1");
                response.put(
                    "summary",
                    Map.of("total", 1, "succeeded", 1, "failed", 0)
                );
                return response;
            }
        );
        assertThat(result.code()).isZero();
        assertThat(result.stderr()).isEmpty();
        assertThat(transport.requests).hasSize(5);
        assertThat(transport.requests.get(0).method()).isEqualTo("GET");
        assertThat(transport.requests.get(0).uri().getPath())
            .isEqualTo("/api/v1/incidents/INC-2026-DSH001");
        assertThat(transport.requests.get(0).headers())
            .containsEntry(
                "Authorization",
                "Bearer service-token-for-test"
            );
        var transitions = transport.requests.subList(2, 4);
        assertThat(
            transitions.stream()
                .map(request ->
                    CODEC.readMap(request.body()).get("target_status")
                )
                .toList()
        ).containsExactly("REMEDIATING", "AI_ANALYZING");
        var writeRequest = transport.requests.get(4);
        assertThat(writeRequest.uri().getPath())
            .isEqualTo(
                "/api/v1/incidents/INC-2026-DSH001/ai-diagnosis"
            );
        assertThat(CODEC.readMap(writeRequest.body()))
            .containsEntry("proposed_action", "service.restart");
        assertThat(notified.get()).containsEntry(
            "approval_id",
            "apr-test-1"
        );
        assertThat(notificationCalls).hasSize(1);
        var printed = CODEC.readMap(result.stdout());
        assertThat(printed)
            .containsEntry("written", true)
            .containsKey("write")
            .containsKey("notification");
        @SuppressWarnings("unchecked")
        var write = (Map<String, Object>) printed.get("write");
        assertThat(write).containsEntry("approval_id", "apr-test-1");
        @SuppressWarnings("unchecked")
        var notification = (Map<String, Object>) printed.get(
            "notification"
        );
        assertThat(notification)
            .containsEntry("delivered", true)
            .containsEntry("request_id", "req-1");
        assertThat(result.stdout()).doesNotContain("service-token-for-test");
    }

    @Test
    void mapsConfigurationAiApiAndNotificationFailures() {
        var settings = Settings.fromEnv(Map.of());
        var missingCreds = run(
            new String[] {"--incident", "INC-2026-DSH001"},
            "",
            settings,
            input -> validOutput("INC-2026-DSH001"),
            null,
            null
        );
        assertThat(missingCreds.code()).isEqualTo(2);
        assertThat(CODEC.readMap(missingCreds.stderr()))
            .extractingByKey("error")
            .asInstanceOf(
                org.assertj.core.api.InstanceOfAssertFactories.MAP
            )
            .containsEntry("code", "CONFIG_ERROR");

        var invalidJson = run(
            new String[] {"--no-write"},
            "not-json",
            settings,
            input -> validOutput("INC-2026-DSH001"),
            null,
            null
        );
        assertThat(invalidJson.code()).isEqualTo(2);
        assertThat(invalidJson.stderr()).contains("CONFIG_ERROR");

        var notObject = run(
            new String[] {"--no-write"},
            "[]",
            settings,
            input -> validOutput("INC-2026-DSH001"),
            null,
            null
        );
        assertThat(notObject.code()).isEqualTo(2);
        assertThat(notObject.stderr()).contains("AI context must be an object");

        var unknownAction = run(
            new String[] {"--no-write"},
            contextJson("INC-2026-DSH001"),
            settings,
            input -> {
                var output = validOutput("INC-2026-DSH001");
                output.put("proposed_action", "shell.exec");
                return output;
            },
            null,
            null
        );
        assertThat(unknownAction.code()).isEqualTo(4);
        assertThat(unknownAction.stderr()).contains("AI_UNKNOWN_ACTION");

        var timeout = run(
            new String[] {"--no-write"},
            contextJson("INC-2026-DSH001"),
            settings,
            input -> {
                throw new OpenClawError(
                    "AI_TIMEOUT",
                    "dsh-pi diagnosis timed out",
                    null,
                    true
                );
            },
            null,
            null
        );
        assertThat(timeout.code()).isEqualTo(5);
        assertThat(timeout.stderr()).contains("AI_TIMEOUT");

        var notifyFailure = run(
            new String[] {"--no-write", "--notify"},
            contextJson("INC-2026-DSH001"),
            settings,
            input -> validOutput("INC-2026-DSH001"),
            null,
            (incident, output, approval) -> {
                throw new dev.lanshi.aiops.infrastructure.integrations.approvals.NotificationError(
                    "NOTIFICATION_FAILED",
                    "channel down",
                    424
                );
            }
        );
        assertThat(notifyFailure.code()).isEqualTo(7);
        assertThat(notifyFailure.stderr()).contains("NOTIFICATION_FAILED");

        var unknownArgs = run(
            new String[] {"--bogus"},
            "",
            settings,
            input -> validOutput("INC-2026-DSH001"),
            null,
            null
        );
        assertThat(unknownArgs.code()).isEqualTo(2);
        assertThat(unknownArgs.stderr()).contains("unrecognized arguments");

        var apiFailureTransport = new FakeApiTransport();
        apiFailureTransport.responses.add(
            json(404, Map.of("message", "incident missing"))
        );
        var apiFailure = run(
            new String[] {
                "--incident",
                "INC-2026-DSH001",
                "--api-url",
                "http://api.test",
                "--api-token",
                "token"
            },
            "",
            settings,
            input -> validOutput("INC-2026-DSH001"),
            apiFailureTransport,
            null
        );
        assertThat(apiFailure.code()).isEqualTo(6);
        assertThat(apiFailure.stderr())
            .contains("AI_UPSTREAM_ERROR")
            .contains("HTTP 404")
            .contains("incident missing");
    }
}
