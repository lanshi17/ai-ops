package dev.lanshi.aiops.workers.triage;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.lanshi.aiops.infrastructure.integrations.approvals.ApprovalHttpTransport;
import dev.lanshi.aiops.infrastructure.integrations.approvals.ApprovalHttpTransportException;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.json.JsonMapper;

class TriageStateAndApiClientTest {

    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );

    @TempDir
    Path tempDir;

    private static final class FakeTransport
        implements ApprovalHttpTransport {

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

    private static ApprovalHttpTransport.Response json(
        int status,
        Object value
    ) {
        return new ApprovalHttpTransport.Response(
            status,
            CODEC.write(value).getBytes(StandardCharsets.UTF_8)
        );
    }

    @Test
    @SuppressWarnings("unchecked")
    void stateStorePersistsStagesFeedbackRetriesAndPrunesTerminalRows()
        throws Exception {
        var path = tempDir.resolve("state/triage.db").toString();
        var store = new TriageStateStore(path);
        try {
            assertThat(Files.isDirectory(tempDir.resolve("state")))
                .isTrue();
            var record = new LinkedHashMap<String, Object>();
            record.put("incident_id", "INC-1");
            record.put("stage", "diagnosing");
            record.put("action", null);
            record.put("target", null);
            record.put("params", Map.of("service", "payments"));
            record.put("approval_id", null);
            record.put("reason", null);
            record.put("attempts", null);
            record.put("last_error", null);
            var saved = store.put(record);
            assertThat(saved).containsKey("updated_at");
            var loaded = store.get("INC-1");
            assertThat(loaded)
                .containsEntry("incident_id", "INC-1")
                .containsEntry("stage", "diagnosing")
                .containsEntry("attempts", 0);
            assertThat((Map<String, Object>) loaded.get("params"))
                .containsEntry("service", "payments");
            assertThat(store.pending())
                .extracting(item -> item.get("incident_id"))
                .containsExactly("INC-1");

            record.put("stage", "done");
            record.put("attempts", 2);
            record.put("last_error", "finished");
            store.put(record);
            assertThat(store.pending()).isEmpty();
            var second = new LinkedHashMap<String, Object>();
            second.put("incident_id", "INC-2");
            second.put("stage", "awaiting_human");
            second.put("attempts", 1);
            store.put(second);
            assertThat(store.pending())
                .extracting(item -> item.get("incident_id"))
                .containsExactly("INC-2");

            var feedback = new LinkedHashMap<String, Object>();
            feedback.put("incident_id", "INC-1");
            feedback.put("job_id", "JOB-1");
            feedback.put("action", "service.restart");
            feedback.put("target", "node-1");
            feedback.put(
                "context",
                Map.of(
                    "token",
                    "synthetic-secret",
                    "service",
                    "payments"
                )
            );
            feedback.put("status", null);
            var savedFeedback = store.putRecoveryFeedback(feedback);
            assertThat(savedFeedback)
                .containsKey("created_at")
                .containsKey("updated_at");
            var loadedFeedback = store.getRecoveryFeedback("INC-1");
            assertThat(loadedFeedback)
                .containsEntry("status", "pending")
                .containsEntry("attempts", 0);
            var firstCreated = String.valueOf(
                loadedFeedback.get("created_at")
            );
            var context = (Map<String, Object>) loadedFeedback.get(
                "context"
            );
            assertThat(context)
                .containsEntry("token", "[REDACTED]")
                .containsEntry("service", "payments");
            assertThat(store.pendingRecoveryFeedback()).hasSize(1);
            var explicitCreated = "2026-01-01T00:00:00.000000Z";
            feedback.put("status", "sent");
            feedback.put("created_at", explicitCreated);
            store.putRecoveryFeedback(feedback);
            assertThat(store.getRecoveryFeedback("INC-1"))
                .containsEntry("created_at", firstCreated)
                .containsEntry("status", "sent");
            assertThat(store.pendingRecoveryFeedback()).isEmpty();
            var secondFeedback = new LinkedHashMap<>(feedback);
            secondFeedback.put("incident_id", "INC-2");
            secondFeedback.put("status", "pending");
            store.putRecoveryFeedback(secondFeedback);
            assertThat(store.pruneFinished(
                7,
                Instant.now().plus(Duration.ofDays(10))
            )).isEqualTo(2);
            assertThat(store.get("INC-1")).isNull();
            assertThat(store.get("INC-2")).isNotNull();
            assertThat(store.getRecoveryFeedback("INC-1")).isNull();
            assertThat(store.getRecoveryFeedback("INC-2")).isNotNull();
            store.deleteRecoveryFeedback("INC-2");
            assertThat(store.getRecoveryFeedback("INC-2")).isNull();
        } finally {
            store.close();
        }
        var memory = new TriageStateStore(":memory:");
        assertThat(memory.get("missing")).isNull();
        memory.close();
    }

    @Test
    @SuppressWarnings("unchecked")
    void apiClientBuildsRequestsBodiesQueriesAndJobMethods() {
        var transport = new FakeTransport();
        transport.responses.add(
            json(
                200,
                Map.of(
                    "items",
                    List.of(
                        Map.of("incident_id", "INC-1"),
                        "ignored",
                        Map.of("incident_id", "INC-2")
                    )
                )
            )
        );
        transport.responses.add(
            json(200, Map.of("incident_id", "INC-1", "status", "RECEIVED"))
        );
        transport.responses.add(
            json(
                200,
                Map.of("approvals", List.of(Map.of("approval_id", "apr-1")))
            )
        );
        transport.responses.add(
            json(200, Map.of("request_id", "perm-1"))
        );
        transport.responses.add(
            json(200, Map.of("request_id", "perm-1", "status", "pending"))
        );
        transport.responses.add(
            json(200, Map.of("request_id", "perm-1", "decision", "approved"))
        );
        transport.responses.add(
            json(200, Map.of("status", "AI_ANALYZING"))
        );
        transport.responses.add(
            json(200, Map.of("next_status", "AWAITING_HUMAN"))
        );
        transport.responses.add(
            json(200, Map.of("status", "VERIFYING"))
        );
        transport.responses.add(
            json(200, Map.of("status", "CLOSED"))
        );
        transport.responses.add(
            json(200, Map.of("ok", true))
        );
        transport.responses.add(
            json(
                200,
                Map.of(
                    "job",
                    Map.of(
                        "job_id",
                        "JOB-1",
                        "lease_token",
                        "lease-1"
                    )
                )
            )
        );
        var noJob = new LinkedHashMap<String, Object>();
        noJob.put("job", null);
        transport.responses.add(json(200, noJob));
        transport.responses.add(
            json(200, Map.of("job_id", "JOB-2", "status", "QUEUED"))
        );
        transport.responses.add(
            json(200, Map.of("job_id", "JOB-1", "status", "RUNNING"))
        );
        transport.responses.add(
            json(200, Map.of("job_id", "JOB-1", "status", "SUCCEEDED"))
        );
        transport.responses.add(
            json(200, Map.of("job_id", "JOB-1", "status", "FAILED"))
        );
        transport.responses.add(
            json(
                200,
                Map.of("items", List.of(Map.of("entry_id", "k-1")))
            )
        );
        transport.responses.add(
            json(200, Map.of("ok", true))
        );
        var client = new IncidentApiClient(
            "http://api.test/",
            "triage-token",
            20.0,
            transport
        );
        assertThat(client.listIncidents("AI_ANALYZING", 50))
            .hasSize(2);
        var listRequest = transport.requests.getFirst();
        assertThat(listRequest.method()).isEqualTo("GET");
        assertThat(listRequest.uri().getPath())
            .isEqualTo("/api/v1/incidents");
        assertThat(listRequest.uri().getRawQuery())
            .isEqualTo("status=AI_ANALYZING&limit=50");
        assertThat(listRequest.headers())
            .containsEntry("Authorization", "Bearer triage-token");
        assertThat(client.getIncident("INC-1"))
            .containsEntry("incident_id", "INC-1");
        assertThat(client.getApprovals("INC-1")).hasSize(1);

        var permission = client.createDshPiPermissionRequest(
            "INC-1",
            "session-1",
            "shell",
            "call-1",
            "need inspect",
            900
        );
        assertThat(permission).containsEntry("request_id", "perm-1");
        var permissionRequest = transport.requests.get(3);
        assertThat(permissionRequest.uri().getPath())
            .isEqualTo(
                "/api/v1/incidents/INC-1/dsh-pi/permission-requests"
            );
        assertThat(CODEC.readMap(permissionRequest.body()))
            .containsEntry("tool_name", "shell")
            .containsEntry("ttl_seconds", 900)
            .containsEntry("session_id", "session-1")
            .containsEntry("call_id", "call-1")
            .containsEntry("reason", "need inspect");
        client.getDshPiPermissionRequest("INC-1", "perm-1");
        assertThat(transport.requests.get(4).uri().getPath())
            .isEqualTo(
                "/api/v1/incidents/INC-1/dsh-pi/permission-requests/perm-1"
            );
        client.decideDshPiPermissionRequest(
            "INC-1",
            "perm-1",
            "approved"
        );
        assertThat(CODEC.readMap(transport.requests.get(5).body()))
            .containsEntry("decision", "approved");
        client.transition(
            "INC-1",
            "AI_ANALYZING",
            "req-1",
            "retry",
            "system"
        );
        assertThat(CODEC.readMap(transport.requests.get(6).body()))
            .containsEntry("target_status", "AI_ANALYZING")
            .containsEntry("request_id", "req-1")
            .containsEntry("reason", "retry");
        var diagnosis = new LinkedHashMap<String, Object>();
        diagnosis.put("incident_id", "INC-1");
        client.recordDiagnosis("INC-1", diagnosis);
        assertThat(transport.requests.get(7).uri().getPath())
            .isEqualTo("/api/v1/incidents/INC-1/ai-diagnosis");
        assertThat(CODEC.readMap(transport.requests.get(7).body()))
            .containsEntry("guidance_request_id", "");
        client.recordExecution("INC-1", Map.of("success", true));
        assertThat(transport.requests.get(8).uri().getPath())
            .isEqualTo("/api/v1/incidents/INC-1/execution");
        client.recordHealthCheck("INC-1", Map.of("success", true));
        assertThat(transport.requests.get(9).uri().getPath())
            .isEqualTo("/api/v1/incidents/INC-1/health-check");
        client.bindFeishuThread("INC-1", "oc_chat", "om_message");
        assertThat(CODEC.readMap(transport.requests.get(10).body()))
            .containsEntry("chat_id", "oc_chat")
            .containsEntry("message_id", "om_message");
        var claimed = client.claimJob("machine-1", "worker-1", 300);
        assertThat((Map<String, Object>) claimed.get("job"))
            .containsEntry("job_id", "JOB-1");
        assertThat(CODEC.readMap(transport.requests.get(11).body()))
            .containsEntry("worker_id", "worker-1")
            .containsEntry("lease_seconds", 300);
        assertThat(client.claimJob("machine-1", null, null).get("job"))
            .isNull();
        client.createJob(
            "service.restart",
            "node-1",
            Map.of("service", "payments"),
            "INC-1",
            "machine-1",
            "approval",
            "operator",
            "medium",
            "approval:apr-1"
        );
        var createBody = CODEC.readMap(transport.requests.get(13).body());
        assertThat(createBody)
            .containsEntry("action", "service.restart")
            .containsEntry("target", "node-1")
            .containsEntry("risk_level", "medium")
            .containsEntry("incident_id", "INC-1")
            .containsEntry("machine_id", "machine-1")
            .containsEntry("requested_by", "operator")
            .containsEntry("idempotency_key", "approval:apr-1")
            .containsEntry("params", Map.of("service", "payments"))
            .doesNotContainKey("source");
        client.heartbeatJob("JOB-1", "lease-1", 60);
        assertThat(transport.requests.get(14).uri().getPath())
            .isEqualTo("/api/v1/jobs/JOB-1/heartbeat");
        assertThat(CODEC.readMap(transport.requests.get(14).body()))
            .containsEntry("lease_seconds", 60);
        client.completeJob(
            "JOB-1",
            "lease-1",
            Map.of("ok", true),
            0,
            120,
            "done"
        );
        assertThat(transport.requests.get(15).uri().getPath())
            .isEqualTo("/api/v1/jobs/JOB-1/complete");
        assertThat(CODEC.readMap(transport.requests.get(15).body()))
            .containsEntry("log_summary", "done")
            .containsEntry("exit_code", 0);
        client.failJob(
            "JOB-1",
            "lease-1",
            Map.of("code", "FAILED"),
            Map.of("ok", false),
            1,
            120,
            null
        );
        assertThat(transport.requests.get(16).uri().getPath())
            .isEqualTo("/api/v1/jobs/JOB-1/fail");
        assertThat(CODEC.readMap(transport.requests.get(16).body()))
            .containsEntry("error", Map.of("code", "FAILED"));
        assertThat(client.searchKnowledge("payments", "High", 5))
            .hasSize(1);
        assertThat(transport.requests.get(17).uri().getRawQuery())
            .isEqualTo(
                "status=approved&limit=5&service=payments&alert_name=High"
            );
        client.appendJobLog(
            "JOB-1",
            "lease-1",
            "info",
            "log message",
            Map.of("step", 1)
        );
        assertThat(transport.requests.get(18).uri().getPath())
            .isEqualTo("/api/v1/jobs/JOB-1/logs");
        assertThat(CODEC.readMap(transport.requests.get(18).body()))
            .containsEntry("message", "log message")
            .containsEntry("data", Map.of("step", 1));
    }

    @Test
    void apiClientMapsHttpTransportAndNonJsonErrors() {
        var transport = new FakeTransport();
        transport.responses.add(
            json(
                409,
                Map.of(
                    "code",
                    "CONFLICT",
                    "message",
                    "rejected triage-token"
                )
            )
        );
        var client = new IncidentApiClient(
            "http://api.test",
            "triage-token",
            20.0,
            transport
        );
        assertThatThrownBy(() -> client.getIncident("INC-1"))
            .isInstanceOfSatisfying(TriageApiError.class, error -> {
                assertThat(error.code()).isEqualTo("CONFLICT");
                assertThat(error.statusCode()).isEqualTo(409);
                assertThat(error.message())
                    .contains("[REDACTED]")
                    .doesNotContain("triage-token");
            });
        var broken = new FakeTransport();
        broken.error = new ApprovalHttpTransportException(
            false,
            "connect",
            new RuntimeException("connect")
        );
        assertThatThrownBy(() ->
            new IncidentApiClient(
                "http://api.test",
                "token",
                20.0,
                broken
            ).getIncident("INC-1")
        )
            .isInstanceOfSatisfying(TriageApiError.class, error -> {
                assertThat(error.code())
                    .isEqualTo("TRIAGE_API_UNAVAILABLE");
                assertThat(error.message())
                    .contains("Incident API request failed");
            });
        var invalid = new FakeTransport();
        invalid.responses.add(
            new ApprovalHttpTransport.Response(
                200,
                "not-json".getBytes(StandardCharsets.UTF_8)
            )
        );
        assertThatThrownBy(() ->
            new IncidentApiClient(
                "http://api.test",
                "token",
                20.0,
                invalid
            ).getIncident("INC-1")
        ).isInstanceOfSatisfying(TriageApiError.class, error -> {
            assertThat(error.code()).isEqualTo("TRIAGE_API_ERROR");
            assertThat(error.message())
                .isEqualTo("Incident API returned non-JSON");
        });
        var serverError = new FakeTransport();
        serverError.responses.add(
            new ApprovalHttpTransport.Response(
                500,
                "not-json".getBytes(StandardCharsets.UTF_8)
            )
        );
        assertThatThrownBy(() ->
            new IncidentApiClient(
                "http://api.test",
                "token",
                20.0,
                serverError
            ).getIncident("INC-1")
        ).isInstanceOfSatisfying(TriageApiError.class, error -> {
            assertThat(error.code()).isEqualTo("TRIAGE_API_ERROR");
            assertThat(error.statusCode()).isEqualTo(500);
            assertThat(error.message()).isEqualTo("HTTP 500");
        });
    }
}
