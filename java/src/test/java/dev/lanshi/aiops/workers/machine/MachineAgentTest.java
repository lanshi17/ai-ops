package dev.lanshi.aiops.workers.machine;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

class MachineAgentTest {

    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );

    private static final class FakeAgentDeps {

        final List<String> calls = new ArrayList<>();
        final List<MachineReportRequest> requests = new ArrayList<>();
        Map<String, Object> report = baseReport();
        Map<String, Object> upload = Map.of(
            "snapshot_id",
            7,
            "inventory_changes",
            Map.of(
                "summary",
                Map.of("available", true, "changed", false)
            )
        );
        List<Map<String, Object>> incidents = List.of(
            Map.of("fingerprint", "x")
        );
        Map<String, Object> emitted = Map.of(
            "total",
            5,
            "created",
            0,
            "deduplicated",
            5
        );
        Map<String, Object> heartbeat = Map.of(
            "status",
            "online",
            "last_seen_at",
            "2026-12-22T15:10:00.000000Z"
        );
        RuntimeException uploadError;
        RuntimeException emitError;
        RuntimeException heartbeatError;

        MachineAgent agent(
            PrintStream output,
            Map<String, String> env
        ) {
            return new MachineAgent(
                output,
                env,
                request -> {
                    requests.add(request);
                    calls.add("build");
                    return report;
                },
                (report, apiUrl, token, timeout) -> {
                    calls.add(
                        "upload:"
                            + (token == null ? "" : token)
                            + ":"
                            + timeout
                    );
                    if (uploadError != null) {
                        throw uploadError;
                    }
                    return upload;
                },
                report -> {
                    calls.add("audit");
                    return incidents;
                },
                (incidents, apiUrl, token, timeout) -> {
                    calls.add("emit");
                    if (emitError != null) {
                        throw emitError;
                    }
                    return emitted;
                },
                (machineId, apiUrl, token, timeout) -> {
                    calls.add("heartbeat");
                    if (heartbeatError != null) {
                        throw heartbeatError;
                    }
                    return heartbeat;
                }
            );
        }
    }

    private static Map<String, Object> baseReport() {
        var report = new LinkedHashMap<String, Object>();
        report.put("machine_id", "lanshi-dev");
        report.put("ok", false);
        report.put("inventory_ok", true);
        report.put("runtime_ok", false);
        report.put("secret_ok", false);
        var counts = new LinkedHashMap<String, Object>();
        counts.put("scanned", 120);
        counts.put("managed", 18);
        counts.put("ignored", 102);
        counts.put("duplicate", 0);
        counts.put("unmanaged", 0);
        counts.put("unreadable", 1);
        counts.put("manifest_ok", 21);
        counts.put("duplicate_groups", 9);
        counts.put("unreviewed_duplicate_groups", 0);
        report.put("counts", counts);
        report.put("action_catalog", List.of(Map.of("name", "test.echo")));
        report.put(
            "runtime_bindings",
            Map.of("uncovered_references", List.of(Map.of("unit", "x")))
        );
        report.put("secret_scan", Map.of("findings_count", 4));
        return report;
    }

    private static AgentConfig config(String tokenEnv) {
        return new AgentConfig(
            "lanshi-dev",
            "http://api.test",
            tokenEnv,
            Path.of("/config/scripts-manifest.yaml"),
            Path.of("/config/scripts-inventory-policy.yaml"),
            null,
            10.0,
            3.0,
            5.0
        );
    }

    private static List<Map<String, Object>> readLines(
        ByteArrayOutputStream output
    ) {
        var text = output.toString(StandardCharsets.UTF_8);
        var lines = text.lines()
            .filter(line -> !line.isBlank())
            .map(CODEC::readMap)
            .toList();
        return lines;
    }

    @Test
    void configDefaultsFlagsAndValidation() {
        var env = new LinkedHashMap<String, String>();
        env.put("AIOPS_MACHINE_ID", "lanshi-dev");
        env.put(
            "AIOPS_INCIDENT_API_URL",
            "https://railway.example.invalid/"
        );
        env.put("AIOPS_API_TOKEN", "synthetic-agent-token");
        env.put(
            "AIOPS_SCRIPT_MANIFEST",
            "/config/scripts-manifest.yaml"
        );
        env.put(
            "AIOPS_SCRIPT_INVENTORY_POLICY",
            "/config/scripts-inventory-policy.yaml"
        );
        var loaded = MachineAgentConfigLoader.load(new String[] {}, env);
        assertThat(loaded.once()).isFalse();
        var defaults = loaded.config();
        assertThat(defaults.machineId()).isEqualTo("lanshi-dev");
        assertThat(defaults.apiUrl())
            .isEqualTo("https://railway.example.invalid");
        assertThat(defaults.tokenEnv()).isEqualTo("AIOPS_API_TOKEN");
        assertThat(defaults.manifestPath()).isEqualTo(
            Path.of("/config/scripts-manifest.yaml")
        );
        assertThat(defaults.policyPath()).isEqualTo(
            Path.of("/config/scripts-inventory-policy.yaml")
        );
        assertThat(defaults.machineRegistry()).isNull();
        assertThat(defaults.reportInterval()).isEqualTo(1800.0);
        assertThat(defaults.heartbeatInterval()).isEqualTo(120.0);
        assertThat(defaults.requestTimeout()).isEqualTo(15.0);

        env.put("OTHER_TOKEN", "synthetic-other-token");
        var custom = MachineAgentConfigLoader.load(
            new String[] {
                "--machine-id",
                "lab",
                "--api-url",
                "http://railway.local",
                "--api-token-env",
                "OTHER_TOKEN",
                "--manifest",
                "/tmp/m.yaml",
                "--policy",
                "/tmp/p.yaml",
                "--machine-registry",
                "/tmp/machines.yaml",
                "--report-interval",
                "30",
                "--heartbeat-interval",
                "5",
                "--request-timeout",
                "2.5"
            },
            env
        ).config();
        assertThat(custom.machineId()).isEqualTo("lab");
        assertThat(custom.apiUrl()).isEqualTo("http://railway.local");
        assertThat(custom.manifestPath()).isEqualTo(Path.of("/tmp/m.yaml"));
        assertThat(custom.policyPath()).isEqualTo(Path.of("/tmp/p.yaml"));
        assertThat(custom.machineRegistry())
            .isEqualTo(Path.of("/tmp/machines.yaml"));
        assertThat(custom.reportInterval()).isEqualTo(30.0);
        assertThat(custom.heartbeatInterval()).isEqualTo(5.0);
        assertThat(custom.requestTimeout()).isEqualTo(2.5);

        assertThatThrownBy(() ->
            MachineAgentConfigLoader.load(
                new String[] {"--machine-id", "Bad ID"},
                env
            )
        ).isInstanceOf(AgentConfigException.class);
        env.put("AIOPS_AGENT_REPORT_INTERVAL_SECONDS", "0");
        assertThatThrownBy(() ->
            MachineAgentConfigLoader.load(new String[] {}, env)
        )
            .isInstanceOf(AgentConfigException.class)
            .hasMessageContaining("INTERVAL");
        env.put(
            "AIOPS_AGENT_REPORT_INTERVAL_SECONDS",
            "not-a-number"
        );
        assertThatThrownBy(() ->
            MachineAgentConfigLoader.load(new String[] {}, env)
        )
            .isInstanceOf(AgentConfigException.class)
            .hasMessageContaining("INTERVAL");
        env.remove("AIOPS_AGENT_REPORT_INTERVAL_SECONDS");
        env.remove("AIOPS_API_TOKEN");
        assertThatThrownBy(() ->
            MachineAgentConfigLoader.load(new String[] {}, env)
        )
            .isInstanceOf(AgentConfigException.class)
            .hasMessageContaining("AIOPS_API_TOKEN");
        env.put("AIOPS_API_TOKEN", "synthetic-agent-token");
        env.remove("AIOPS_INCIDENT_API_URL");
        assertThatThrownBy(() ->
            MachineAgentConfigLoader.load(new String[] {}, env)
        )
            .isInstanceOf(AgentConfigException.class)
            .hasMessageContaining("AIOPS_INCIDENT_API_URL");
    }

    @Test
    void runOnceEmitsSanitizedReportAndHeartbeatEvents() {
        var deps = new FakeAgentDeps();
        var env = Map.of("TEST_AGENT_TOKEN", "synthetic-secret-token");
        var output = new ByteArrayOutputStream();
        var agent = deps.agent(
            new PrintStream(output, true, StandardCharsets.UTF_8),
            env
        );
        assertThat(agent.runOnce(config("TEST_AGENT_TOKEN"))).isZero();
        var lines = readLines(output);
        assertThat(lines).hasSize(2);
        assertThat(lines.get(0))
            .containsEntry("event", "report")
            .containsEntry("ok", false)
            .containsEntry("uploaded", true)
            .containsEntry("snapshot_id", 7)
            .containsEntry("action_catalog_count", 1)
            .containsEntry("runtime_uncovered_count", 1)
            .containsEntry("masked_findings_count", 4);
        @SuppressWarnings("unchecked")
        var counts = (Map<String, Object>) lines.get(0).get("counts");
        assertThat(counts)
            .containsEntry("scanned", 120)
            .containsEntry("unreadable", 1);
        @SuppressWarnings("unchecked")
        var incidents = (Map<String, Object>) lines.get(0).get(
            "incidents"
        );
        assertThat(incidents)
            .containsEntry("total", 5)
            .containsEntry("created", 0)
            .containsEntry("deduplicated", 5);
        @SuppressWarnings("unchecked")
        var changes = (Map<String, Object>) lines.get(0).get(
            "inventory_changes"
        );
        assertThat(changes).containsEntry("changed", false);
        assertThat(lines.get(1))
            .containsEntry("event", "heartbeat")
            .containsEntry("status", "online")
            .containsEntry("ok", true);
        assertThat(deps.calls)
            .containsExactly(
                "build",
                "upload:synthetic-secret-token:5.0",
                "audit",
                "emit",
                "heartbeat"
            );
        var request = deps.requests.getFirst();
        assertThat(request.roots()).isEmpty();
        assertThat(request.secretScan()).isTrue();
        assertThat(request.manifestPath()).isEqualTo(
            Path.of("/config/scripts-manifest.yaml")
        );
        assertThat(output.toString(StandardCharsets.UTF_8))
            .doesNotContain("synthetic-secret-token")
            .doesNotContain("/config/")
            .doesNotContain("/home/");
    }

    @Test
    void redactsUploadAndHeartbeatErrorsWithoutLosingOtherCycle() {
        var env = Map.of("TEST_AGENT_TOKEN", "synthetic-secret-token");
        var deps = new FakeAgentDeps();
        deps.uploadError = new MachineUploadException(
            "UNAUTHORIZED",
            "server rejected synthetic-secret-token",
            401
        );
        var output = new ByteArrayOutputStream();
        var agent = deps.agent(
            new PrintStream(output, true, StandardCharsets.UTF_8),
            env
        );
        assertThat(agent.runOnce(config("TEST_AGENT_TOKEN"))).isEqualTo(1);
        var lines = readLines(output);
        assertThat(lines)
            .extracting(line -> line.get("event"))
            .containsExactly("report_error", "heartbeat");
        @SuppressWarnings("unchecked")
        var error = (Map<String, Object>) lines.get(0).get("error");
        assertThat(error)
            .containsEntry("code", "UNAUTHORIZED")
            .containsEntry("status_code", 401);
        assertThat(String.valueOf(error.get("message")))
            .contains("[REDACTED]")
            .doesNotContain("synthetic-secret-token");

        var heartbeatFailure = new FakeAgentDeps();
        heartbeatFailure.heartbeatError = new MachineUploadException(
            "UNAVAILABLE",
            "heartbeat failed synthetic-secret-token",
            503
        );
        var secondOutput = new ByteArrayOutputStream();
        var secondAgent = heartbeatFailure.agent(
            new PrintStream(
                secondOutput,
                true,
                StandardCharsets.UTF_8
            ),
            env
        );
        assertThat(secondAgent.runOnce(config("TEST_AGENT_TOKEN")))
            .isEqualTo(1);
        var secondLines = readLines(secondOutput);
        assertThat(secondLines)
            .extracting(line -> line.get("event"))
            .containsExactly("report", "heartbeat_error");
        @SuppressWarnings("unchecked")
        var heartbeatError =
            (Map<String, Object>) secondLines.get(1).get("error");
        assertThat(heartbeatError)
            .containsEntry("code", "UNAVAILABLE")
            .containsEntry("status_code", 503);
        assertThat(secondOutput.toString(StandardCharsets.UTF_8))
            .doesNotContain("synthetic-secret-token");
    }

    @Test
    void missingTokenReportsConfigErrorAndCycleReturnsRuntime() {
        var deps = new FakeAgentDeps();
        var output = new ByteArrayOutputStream();
        var agent = deps.agent(
            new PrintStream(output, true, StandardCharsets.UTF_8),
            Map.of()
        );
        assertThat(
            agent.runReportCycle(config("TEST_AGENT_TOKEN"))
        ).isEqualTo(1);
        var line = readLines(output).getFirst();
        assertThat(line).containsEntry("event", "report_error");
        @SuppressWarnings("unchecked")
        var error = (Map<String, Object>) line.get("error");
        assertThat(error).containsEntry("code", "REPORT_ERROR");
        assertThat(String.valueOf(error.get("message")))
            .contains("TEST_AGENT_TOKEN");
    }

    @Test
    void daemonSchedulesHeartbeatBeforeReportAndStopsOnFailure() {
        var deps = new FakeAgentDeps();
        var output = new ByteArrayOutputStream();
        var agent = deps.agent(
            new PrintStream(output, true, StandardCharsets.UTF_8),
            Map.of()
        );
        var events = new ArrayList<String>();
        var clock = new StopClock(10.5);
        var config = new AgentConfig(
            "lanshi-dev",
            "http://api.test",
            "TEST_AGENT_TOKEN",
            null,
            null,
            null,
            10.0,
            3.0,
            5.0
        );
        var code = agent.runDaemon(
            config,
            clock,
            clock::now,
            cfg -> {
                events.add("report");
                return 0;
            },
            cfg -> {
                events.add("heartbeat");
                return 0;
            }
        );
        assertThat(code).isZero();
        assertThat(events).containsExactly(
            "report",
            "heartbeat",
            "heartbeat",
            "heartbeat",
            "heartbeat",
            "report"
        );
        var failureEvents = new ArrayList<String>();
        var failure = agent.runDaemon(
            config,
            new StopClock(100.0),
            new StopClock(100.0)::now,
            cfg -> {
                failureEvents.add("report");
                return 1;
            },
            cfg -> {
                failureEvents.add("heartbeat");
                return 0;
            }
        );
        assertThat(failure).isEqualTo(1);
        assertThat(failureEvents).containsExactly("report");
    }

    @Test
    void cliOnceAndConfigErrorPaths() {
        var env = new LinkedHashMap<String, String>();
        env.put("AIOPS_MACHINE_ID", "lanshi-dev");
        env.put("AIOPS_INCIDENT_API_URL", "http://api.test");
        env.put("AIOPS_API_TOKEN", "synthetic-agent-token");
        var deps = new FakeAgentDeps();
        var output = new ByteArrayOutputStream();
        var agent = deps.agent(
            new PrintStream(output, true, StandardCharsets.UTF_8),
            env
        );
        assertThat(
            MachineAgentCli.run(
                new String[] {"--once"},
                env,
                new PrintStream(output, true, StandardCharsets.UTF_8),
                new PrintStream(new ByteArrayOutputStream()),
                agent,
                null
            )
        ).isZero();
        assertThat(deps.calls).contains("build", "heartbeat");

        var missingEnv = new LinkedHashMap<>(env);
        missingEnv.remove("AIOPS_MACHINE_ID");
        var errorOutput = new ByteArrayOutputStream();
        assertThat(
            MachineAgentCli.run(
                new String[] {"--once"},
                missingEnv,
                new PrintStream(
                    errorOutput,
                    true,
                    StandardCharsets.UTF_8
                ),
                new PrintStream(new ByteArrayOutputStream()),
                agent,
                null
            )
        ).isEqualTo(2);
        var error = CODEC.readMap(
            errorOutput.toString(StandardCharsets.UTF_8)
        );
        assertThat(error).containsEntry("event", "agent_error");
        @SuppressWarnings("unchecked")
        var detail = (Map<String, Object>) error.get("error");
        assertThat(detail).containsEntry("code", "CONFIG_ERROR");
        env.put("AIOPS_AGENT_ONCE", "not-bool");
        var badOnce = new ByteArrayOutputStream();
        assertThat(
            MachineAgentCli.run(
                new String[] {},
                env,
                new PrintStream(badOnce, true, StandardCharsets.UTF_8),
                new PrintStream(new ByteArrayOutputStream()),
                agent,
                null
            )
        ).isEqualTo(2);
        assertThat(
            String.valueOf(
                ((Map<?, ?>) CODEC.readMap(
                    badOnce.toString(StandardCharsets.UTF_8)
                ).get("error")).get("message")
            )
        ).contains("boolean");
    }

    private static final class StopClock
        implements MachineAgent.StopEvent {

        private final double stopAt;
        private double value;

        StopClock(double stopAt) {
            this.stopAt = stopAt;
        }

        double now() {
            return value;
        }

        @Override
        public boolean isSet() {
            return value >= stopAt;
        }

        @Override
        public boolean waitFor(double seconds) {
            value += seconds;
            return isSet();
        }
    }
}
