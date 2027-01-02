package dev.lanshi.aiops.workers.triage;

import static org.assertj.core.api.Assertions.assertThat;

import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.execution.registry.DefaultActionRegistry;
import dev.lanshi.aiops.infrastructure.integrations.approvals.ApprovalHttpTransport;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

class TriageWorkerCliAndPermissionTest {

    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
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

    private static Settings permissionSettings() {
        return Settings.fromEnv(
            Map.of(
                "AIOPS_API_TOKEN",
                "test-token",
                "AIOPS_DSH_PI_PERMISSION_TIMEOUT_SECONDS",
                "1.0",
                "AIOPS_DSH_PI_PERMISSION_POLL_SECONDS",
                "0.05"
            )
        );
    }

    private static TriageWorker permissionWorker(
        Settings settings,
        FakeTransport transport
    ) {
        return new TriageWorker(
            settings,
            new IncidentApiClient(
                "http://api.test",
                "test-token",
                20.0,
                transport
            ),
            DefaultActionRegistry.build(),
            input -> Map.of(),
            payload -> Map.of("delivered", true),
            new TriageStateStore(":memory:"),
            null,
            null
        );
    }

    @Test
    void pollsPermissionRequestUntilApprovedOrRejectedAndFailsClosed() {
        var approvedTransport = new FakeTransport();
        approvedTransport.responses.add(
            json(
                200,
                Map.of(
                    "request_id",
                    "perm-test",
                    "status",
                    "pending"
                )
            )
        );
        approvedTransport.responses.add(
            json(200, Map.of("status", "approved"))
        );
        var worker = permissionWorker(
            permissionSettings(),
            approvedTransport
        );
        var outcome = worker.handleDshPiPermission(
            "INC-2026-PERM1",
            Map.of(
                "toolName",
                "bash",
                "sessionId",
                "s1",
                "callId",
                "c1",
                "reason",
                "check"
            )
        );
        assertThat(outcome).isEqualTo("allowed-once");
        assertThat(approvedTransport.requests).hasSize(2);
        assertThat(approvedTransport.requests.get(0).uri().getPath())
            .isEqualTo(
                "/api/v1/incidents/INC-2026-PERM1/dsh-pi/permission-requests"
            );
        assertThat(CODEC.readMap(approvedTransport.requests.get(0).body()))
            .containsEntry("tool_name", "bash")
            .containsEntry("session_id", "s1")
            .containsEntry("call_id", "c1")
            .containsEntry("reason", "check")
            .containsEntry("ttl_seconds", 5);
        assertThat(approvedTransport.requests.get(1).uri().getPath())
            .isEqualTo(
                "/api/v1/incidents/INC-2026-PERM1/dsh-pi/permission-requests/perm-test"
            );
        worker.close();

        var rejectedTransport = new FakeTransport();
        rejectedTransport.responses.add(
            json(
                200,
                Map.of(
                    "request_id",
                    "perm-test",
                    "status",
                    "pending"
                )
            )
        );
        rejectedTransport.responses.add(
            json(200, Map.of("status", "rejected"))
        );
        var rejectedWorker = permissionWorker(
            permissionSettings(),
            rejectedTransport
        );
        assertThat(
            rejectedWorker.handleDshPiPermission(
                "INC-PERM2",
                Map.of("toolName", "write")
            )
        ).isEqualTo("rejected");
        rejectedWorker.close();

        var missingTransport = new FakeTransport();
        missingTransport.responses.add(json(200, Map.of()));
        var missingWorker = permissionWorker(
            permissionSettings(),
            missingTransport
        );
        assertThat(
            missingWorker.handleDshPiPermission(
                "INC-PERM3",
                Map.of("toolName", "bash")
            )
        ).isEqualTo("rejected");
        assertThat(missingTransport.requests).hasSize(1);
        missingWorker.close();

        var failingWorker = permissionWorker(
            permissionSettings(),
            new FakeTransport()
        );
        assertThat(
            failingWorker.handleDshPiPermission(
                "INC-PERM4",
                Map.of("toolName", "bash")
            )
        ).isEqualTo("rejected");
        failingWorker.close();
    }

    @Test
    @SuppressWarnings("unchecked")
    void cliOnceAppliesOverridesAndReportsConfigErrors() {
        var env = new HashMap<String, String>();
        env.put("AIOPS_API_TOKEN", "test-token");
        var transport = new FakeTransport();
        transport.responses.add(json(200, Map.of("items", List.of())));
        transport.responses.add(json(200, Map.of("items", List.of())));
        var captured = new AtomicReference<Settings>();
        var output = new ByteArrayOutputStream();
        var error = new ByteArrayOutputStream();
        var code = TriageWorkerCli.run(
            new String[] {
                "--once",
                "--interval",
                "2",
                "--max-age",
                "120",
                "--state-db",
                "/tmp/custom-triage.db"
            },
            env,
            new PrintStream(output, true, StandardCharsets.UTF_8),
            new PrintStream(error, true, StandardCharsets.UTF_8),
            settings -> {
                captured.set(settings);
                return new TriageWorker(
                    settings,
                    new IncidentApiClient(
                        "http://api.test",
                        "test-token",
                        20.0,
                        transport
                    ),
                    DefaultActionRegistry.build(),
                    input -> Map.of(),
                    payload -> Map.of("delivered", true),
                    new TriageStateStore(":memory:"),
                    null,
                    null
                );
            },
            null
        );
        assertThat(code).isZero();
        assertThat(error.toString(StandardCharsets.UTF_8)).isEmpty();
        var rendered = output.toString(StandardCharsets.UTF_8);
        assertThat(rendered).doesNotContain("test-token");
        var result = CODEC.readMap(rendered);
        assertThat(result)
            .containsEntry("event", "triage_cycle")
            .containsEntry("pending", 0);
        var capturedSettings = captured.get();
        assertThat(capturedSettings.triagePollIntervalSeconds())
            .isEqualTo(2.0);
        assertThat(capturedSettings.triageMaxAgeSeconds()).isEqualTo(120);
        assertThat(capturedSettings.triageStateDbPath())
            .isEqualTo("/tmp/custom-triage.db");

        var configError = new ByteArrayOutputStream();
        var configCode = TriageWorkerCli.run(
            new String[] {"--once"},
            env,
            new PrintStream(new ByteArrayOutputStream()),
            new PrintStream(
                configError,
                true,
                StandardCharsets.UTF_8
            ),
            settings -> {
                throw new IllegalArgumentException(
                    "AIOPS_API_TOKEN is required"
                );
            },
            null
        );
        assertThat(configCode).isEqualTo(2);
        var configBody = CODEC.readMap(
            configError.toString(StandardCharsets.UTF_8)
        );
        assertThat(configBody)
            .containsEntry("event", "triage_config_error");
        assertThat(configBody)
            .extractingByKey("error")
            .asInstanceOf(
                org.assertj.core.api.InstanceOfAssertFactories.STRING
            )
            .contains("AIOPS_API_TOKEN");

        var invalidArgsError = new ByteArrayOutputStream();
        var invalidArgs = TriageWorkerCli.run(
            new String[] {"--interval", "bad"},
            env,
            new PrintStream(new ByteArrayOutputStream()),
            new PrintStream(
                invalidArgsError,
                true,
                StandardCharsets.UTF_8
            ),
            settings -> {
                throw new AssertionError("factory should not run");
            },
            null
        );
        assertThat(invalidArgs).isEqualTo(2);
        assertThat(CODEC.readMap(
            invalidArgsError.toString(StandardCharsets.UTF_8)
        )).containsEntry("event", "triage_config_error");
    }
}
