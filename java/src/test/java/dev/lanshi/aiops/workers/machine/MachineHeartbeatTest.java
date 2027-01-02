package dev.lanshi.aiops.workers.machine;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.lanshi.aiops.infrastructure.integrations.approvals.ApprovalHttpTransport;
import dev.lanshi.aiops.infrastructure.integrations.approvals.ApprovalHttpTransportException;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

class MachineHeartbeatTest {

    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );
    private static final Map<String, Object> MACHINE_RESPONSE = Map.of(
        "machine_id",
        "host-a",
        "status",
        "online",
        "last_seen_at",
        "2026-12-22T13:00:00.000000Z",
        "heartbeat",
        true
    );

    private static final class FakeTransport
        implements ApprovalHttpTransport {

        final List<Request> requests = new ArrayList<>();
        Response response;
        RuntimeException error;

        @Override
        public Response send(Request request) {
            requests.add(request);
            if (error != null) {
                throw error;
            }
            return response;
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

    private record CliResult(int code, String output) {}

    private static CliResult runCli(
        String[] args,
        Map<String, String> env,
        HeartbeatSender sender
    ) {
        var output = new ByteArrayOutputStream();
        var error = new ByteArrayOutputStream();
        var code = MachineHeartbeatCli.run(
            args,
            env,
            new PrintStream(output, true, StandardCharsets.UTF_8),
            new PrintStream(error, true, StandardCharsets.UTF_8),
            sender
        );
        return new CliResult(
            code,
            output.toString(StandardCharsets.UTF_8)
        );
    }

    @Test
    void sendsHeartbeatAndMapsRejectionsAndTransportFailures() {
        var transport = new FakeTransport();
        transport.response = json(200, MACHINE_RESPONSE);
        var client = new MachineHeartbeatClient(transport);
        var response = client.send(
            "host-a",
            "http://api.test/",
            "synthetic-token",
            7.0
        );
        assertThat(response).containsAllEntriesOf(MACHINE_RESPONSE);
        assertThat(transport.requests).hasSize(1);
        var request = transport.requests.getFirst();
        assertThat(request.method()).isEqualTo("POST");
        assertThat(request.uri().toString())
            .isEqualTo(
                "http://api.test/api/v1/machines/host-a/heartbeat"
            );
        assertThat(request.headers())
            .containsEntry("Authorization", "Bearer synthetic-token");
        assertThat(request.body()).isEmpty();

        transport.response = json(
            401,
            Map.of(
                "code",
                "UNAUTHENTICATED",
                "message",
                "Missing or invalid API token"
            )
        );
        assertThatThrownBy(() ->
            client.send(
                "host-a",
                "http://api.test",
                "bad-token",
                7.0
            )
        ).isInstanceOfSatisfying(MachineUploadException.class, error -> {
            assertThat(error.code()).isEqualTo("UNAUTHENTICATED");
            assertThat(error.statusCode()).isEqualTo(401);
            assertThat(error.message()).doesNotContain("bad-token");
        });

        var broken = new FakeTransport();
        broken.error = new ApprovalHttpTransportException(
            false,
            "connection failed",
            new RuntimeException("connection failed")
        );
        assertThatThrownBy(() ->
            new MachineHeartbeatClient(broken).send(
                "host-a",
                "http://api.test",
                "token",
                7.0
            )
        )
            .isInstanceOfSatisfying(
                MachineReportException.class,
                error ->
                    assertThat(error.getMessage()).contains(
                        "heartbeat request failed"
                    )
            );
        assertThatThrownBy(() ->
            client.send("host-a", "http://api.test", "", 7.0)
        ).isInstanceOf(MachineReportException.class);
        assertThatThrownBy(() ->
            client.send("Bad ID", "http://api.test", "token", 7.0)
        ).isInstanceOf(MachineReportException.class);
        assertThatThrownBy(() ->
            client.send("host-a", "http://api.test", "token", 0)
        ).isInstanceOf(MachineReportException.class);

        var invalid = new FakeTransport();
        invalid.response = new ApprovalHttpTransport.Response(
            200,
            "not-json".getBytes(StandardCharsets.UTF_8)
        );
        assertThatThrownBy(() ->
            new MachineHeartbeatClient(invalid).send(
                "host-a",
                "http://api.test",
                "token",
                7.0
            )
        ).isInstanceOfSatisfying(MachineUploadException.class, error -> {
            assertThat(error.code()).isEqualTo("INVALID_RESPONSE");
            assertThat(error.message()).contains("valid JSON");
        });
        var array = new FakeTransport();
        array.response = json(200, List.of("not-object"));
        assertThatThrownBy(() ->
            new MachineHeartbeatClient(array).send(
                "host-a",
                "http://api.test",
                "token",
                7.0
            )
        ).isInstanceOfSatisfying(MachineUploadException.class, error -> {
            assertThat(error.code()).isEqualTo("INVALID_RESPONSE");
            assertThat(error.message()).contains("JSON object");
        });
    }

    @Test
    void cliSuccessUsageAndErrorPaths() {
        var calls = new ArrayList<Map<String, Object>>();
        var env = new LinkedHashMap<String, String>();
        env.put("TEST_HEARTBEAT_TOKEN", "synthetic-secret-token");
        var success = runCli(
            new String[] {
                "--machine-id",
                "host-a",
                "--api-url",
                "http://api.test",
                "--api-token-env",
                "TEST_HEARTBEAT_TOKEN",
                "--request-timeout",
                "5"
            },
            env,
            (machineId, apiUrl, token, timeout) -> {
                var call = new LinkedHashMap<String, Object>();
                call.put("machine_id", machineId);
                call.put("api_url", apiUrl);
                call.put("token", token);
                call.put("timeout", timeout);
                calls.add(call);
                return MACHINE_RESPONSE;
            }
        );
        assertThat(success.code()).isZero();
        assertThat(success.output())
            .doesNotContain("synthetic-secret-token");
        assertThat(CODEC.readMap(success.output()))
            .containsEntry("ok", true)
            .containsEntry("machine_id", "host-a")
            .containsEntry("status", "online")
            .containsEntry(
                "last_seen_at",
                "2026-12-22T13:00:00.000000Z"
            )
            .containsEntry("heartbeat", true);
        assertThat(calls).hasSize(1);
        assertThat(calls.getFirst())
            .containsEntry("machine_id", "host-a")
            .containsEntry("api_url", "http://api.test")
            .containsEntry("token", "synthetic-secret-token")
            .containsEntry("timeout", 5.0);

        var missingToken = runCli(
            new String[] {
                "--machine-id",
                "host-a",
                "--api-token-env",
                "TEST_HEARTBEAT_TOKEN"
            },
            Map.of(),
            (machineId, apiUrl, token, timeout) -> MACHINE_RESPONSE
        );
        assertThat(missingToken.code()).isEqualTo(2);
        assertThat(
            String.valueOf(
                CODEC.readMap(missingToken.output()).get("error")
            )
        ).contains("TEST_HEARTBEAT_TOKEN");
        var missingId = runCli(
            new String[] {},
            Map.of(),
            (machineId, apiUrl, token, timeout) -> MACHINE_RESPONSE
        );
        assertThat(missingId.code()).isEqualTo(2);
        assertThat(
            String.valueOf(
                CODEC.readMap(missingId.output()).get("error")
            )
        ).contains("machine-id");
        var badId = runCli(
            new String[] {"--machine-id", "Bad ID"},
            Map.of(),
            (machineId, apiUrl, token, timeout) -> MACHINE_RESPONSE
        );
        assertThat(badId.code()).isEqualTo(2);
        assertThat(
            String.valueOf(
                CODEC.readMap(badId.output()).get("error")
            )
        ).contains("machine_id");
        var badTimeout = runCli(
            new String[] {
                "--machine-id",
                "host-a",
                "--api-token-env",
                "TEST_HEARTBEAT_TOKEN",
                "--request-timeout",
                "0"
            },
            env,
            (machineId, apiUrl, token, timeout) -> MACHINE_RESPONSE
        );
        assertThat(badTimeout.code()).isEqualTo(2);
        assertThat(
            String.valueOf(
                CODEC.readMap(badTimeout.output()).get("error")
            )
        ).contains("timeout");

        var rejected = runCli(
            new String[] {
                "--machine-id",
                "host-a",
                "--api-token-env",
                "TEST_HEARTBEAT_TOKEN"
            },
            env,
            (machineId, apiUrl, token, timeout) -> {
                throw new MachineUploadException(
                    "UNAUTHENTICATED",
                    "Missing or invalid API token",
                    401
                );
            }
        );
        assertThat(rejected.code()).isEqualTo(1);
        assertThat(rejected.output())
            .doesNotContain("synthetic-secret-token");
        var rejectedBody = CODEC.readMap(rejected.output());
        assertThat(rejectedBody)
            .containsEntry("ok", false)
            .containsEntry("heartbeat", false);
        @SuppressWarnings("unchecked")
        var error = (Map<String, Object>) rejectedBody.get("error");
        assertThat(error)
            .containsEntry("code", "UNAUTHENTICATED")
            .containsEntry("status_code", 401);

        var transportFailure = runCli(
            new String[] {
                "--machine-id",
                "host-a",
                "--api-token-env",
                "TEST_HEARTBEAT_TOKEN"
            },
            env,
            (machineId, apiUrl, token, timeout) -> {
                throw new MachineReportException(
                    "heartbeat request failed: ConnectError"
                );
            }
        );
        assertThat(transportFailure.code()).isEqualTo(2);
        assertThat(
            String.valueOf(
                CODEC.readMap(transportFailure.output()).get("error")
            )
        ).contains("heartbeat request failed");
    }
}
