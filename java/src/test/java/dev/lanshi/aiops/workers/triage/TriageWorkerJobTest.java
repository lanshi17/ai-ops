package dev.lanshi.aiops.workers.triage;

import static org.assertj.core.api.Assertions.assertThat;

import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.execution.action_wrapper.ActionWrapper;
import dev.lanshi.aiops.infrastructure.execution.registry.DefaultActionRegistry;
import dev.lanshi.aiops.infrastructure.integrations.approvals.ApprovalHttpTransport;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

class TriageWorkerJobTest {

    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );
    private static final Instant NOW = Instant.parse(
        "2026-12-29T12:00:00Z"
    );

    private static final class FakeTransport
        implements ApprovalHttpTransport {

        final List<Request> requests = new ArrayList<>();
        final List<Response> responses = new ArrayList<>();

        @Override
        public Response send(Request request) {
            requests.add(request);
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

    private static Settings settings() {
        return Settings.fromEnv(
            Map.of(
                "AIOPS_API_TOKEN",
                "test-token",
                "AIOPS_TRIAGE_MACHINE_ID",
                "lanshi-dev",
                "AIOPS_TRIAGE_EXECUTE_ACTIONS",
                "true",
                "AIOPS_DASHBOARD_URL",
                "https://dash.example/dashboard/"
            )
        );
    }

    private static Map<String, Object> claimedJob() {
        return Map.of(
            "job",
            Map.of(
                "job_id",
                "JOB-1",
                "lease_token",
                "lease-1",
                "action",
                "service.restart",
                "target",
                "lanshi-dev",
                "incident_id",
                "INC-1",
                "params",
                Map.of("service", "payments")
            )
        );
    }

    private static FakeTransport transportFor(
        Map<String, Object> terminalResponse,
        Map<String, Object> incidentResponse
    ) {
        var transport = new FakeTransport();
        transport.responses.add(json(200, claimedJob()));
        transport.responses.add(json(200, Map.of("status", "RUNNING")));
        transport.responses.add(json(200, Map.of("ok", true)));
        transport.responses.add(json(200, terminalResponse));
        if (incidentResponse != null) {
            transport.responses.add(json(200, incidentResponse));
        }
        var noJob = new LinkedHashMap<String, Object>();
        noJob.put("job", null);
        transport.responses.add(json(200, noJob));
        transport.responses.add(json(200, Map.of("items", List.of())));
        transport.responses.add(json(200, Map.of("items", List.of())));
        transport.responses.add(json(200, noJob));
        return transport;
    }

    private static TriageWorker worker(
        FakeTransport transport,
        TriageWorker.ActionRunner actionRunner,
        List<Map<String, Object>> notifications
    ) {
        return new TriageWorker(
            settings(),
            new IncidentApiClient(
                "http://api.test",
                "test-token",
                20.0,
                transport
            ),
            DefaultActionRegistry.build(),
            input -> Map.of(),
            payload -> {
                notifications.add(payload);
                return Map.of("delivered", true);
            },
            new TriageStateStore(":memory:"),
            actionRunner
        );
    }

    @Test
    void claimsExecutesAndCompletesJob() {
        var transport = transportFor(
            Map.of("job_id", "JOB-1", "status", "SUCCEEDED"),
            Map.of(
                "incident_id",
                "INC-1",
                "status",
                "CLOSED",
                "alert",
                Map.of("alert_name", "HighErrorRate"),
                "ai_diagnosis",
                Map.of("diagnosis", "worker stuck"),
                "resolution",
                Map.of(
                    "manual_close",
                    false,
                    "health_check",
                    Map.of(
                        "success",
                        true,
                        "result",
                        Map.of(
                            "healthy",
                            true,
                            "source",
                            "independent-probe"
                        )
                    )
                )
            )
        );
        var runner = new TriageWorker.ActionRunner() {
            @Override
            public ActionWrapper.Result run(Object payload) {
                return new ActionWrapper.Result(
                    Map.of(
                        "success",
                        true,
                        "result",
                        Map.of("repaired", "payments"),
                        "duration_ms",
                        50
                    ),
                    0
                );
            }
        };
        var notifications = new ArrayList<Map<String, Object>>();
        var worker = worker(transport, runner, notifications);
        var summary = worker.pollOnce(NOW);
        assertThat(summary)
            .containsEntry("jobs_claimed", 1)
            .containsEntry("jobs_completed", 1)
            .containsEntry("executed", 1)
            .containsEntry("notified", 1);
        assertThat(transport.requests).hasSize(9);
        assertThat(transport.requests.get(0).uri().getPath())
            .isEqualTo("/api/v1/machines/lanshi-dev/jobs/claim");
        assertThat(CODEC.readMap(transport.requests.get(0).body()))
            .containsEntry("worker_id", "triage-worker:lanshi-dev")
            .containsEntry("lease_seconds", 300);
        assertThat(transport.requests.get(1).uri().getPath())
            .isEqualTo("/api/v1/jobs/JOB-1/heartbeat");
        assertThat(transport.requests.get(2).uri().getPath())
            .isEqualTo("/api/v1/jobs/JOB-1/logs");
        assertThat(transport.requests.get(3).uri().getPath())
            .isEqualTo("/api/v1/jobs/JOB-1/complete");
        var completeBody = CODEC.readMap(
            transport.requests.get(3).body()
        );
        assertThat(completeBody)
            .containsEntry("lease_token", "lease-1")
            .containsEntry("exit_code", 0)
            .containsEntry("duration_ms", 50)
            .containsEntry(
                "log_summary",
                "action=service.restart success=true"
            )
            .containsEntry(
                "result",
                Map.of("repaired", "payments")
            );
        assertThat(transport.requests.get(4).uri().getPath())
            .isEqualTo("/api/v1/incidents/INC-1");
        assertThat(notifications).hasSize(1);
        assertThat(String.valueOf(notifications.getFirst().get("content")))
            .contains("健康检查已确认恢复")
            .contains("INC-1");
        worker.close();
    }

    @Test
    void reportsFailedActionWithErrorPayload() {
        var transport = transportFor(
            Map.of("job_id", "JOB-1", "status", "FAILED"),
            null
        );
        var runner = new TriageWorker.ActionRunner() {
            @Override
            public ActionWrapper.Result run(Object payload) {
                return new ActionWrapper.Result(
                    Map.of(
                        "success",
                        false,
                        "result",
                        Map.of("step", "restart"),
                        "error",
                        Map.of(
                            "code",
                            "SCRIPT_FAILED",
                            "message",
                            "boom"
                        ),
                        "duration_ms",
                        20
                    ),
                    6
                );
            }
        };
        var notifications = new ArrayList<Map<String, Object>>();
        var worker = worker(transport, runner, notifications);
        var summary = worker.pollOnce(NOW);
        assertThat(summary)
            .containsEntry("jobs_claimed", 1)
            .containsEntry("jobs_failed", 1)
            .containsEntry("executed", 0);
        assertThat(notifications).isEmpty();
        assertThat(transport.requests.get(3).uri().getPath())
            .isEqualTo("/api/v1/jobs/JOB-1/fail");
        var failBody = CODEC.readMap(
            transport.requests.get(3).body()
        );
        assertThat(failBody)
            .containsEntry("error", Map.of(
                "code",
                "SCRIPT_FAILED",
                "message",
                "boom"
            ))
            .containsEntry("exit_code", 6)
            .containsEntry("duration_ms", 20)
            .containsEntry(
                "log_summary",
                "job=JOB-1 error=SCRIPT_FAILED"
            );
        worker.close();
    }
}
