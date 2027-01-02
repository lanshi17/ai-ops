package dev.lanshi.aiops.workers.monitoring;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.lanshi.aiops.infrastructure.config.MachineDefinition;
import dev.lanshi.aiops.infrastructure.integrations.approvals.ApprovalHttpTransport;
import dev.lanshi.aiops.infrastructure.integrations.approvals.ApprovalHttpTransportException;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.json.JsonMapper;

class MonitoringCollectorTest {

    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );
    private static final Instant NOW = Instant.parse(
        "2026-12-28T12:00:00Z"
    );

    @TempDir
    Path tempDir;

    private Path registry(String name, boolean includeDisabled)
        throws Exception {
        var path = tempDir.resolve(name);
        var text =
            "schema_version: 1\nmachines:\n"
                + "  - machine_id: host-a\n"
                + "    name: host-a\n"
                + "    address: 127.0.0.1\n"
                + "    transport: local\n"
                + "    environment: test\n"
                + "    enabled: true\n";
        if (includeDisabled) {
            text += "  - machine_id: host-b\n"
                + "    name: host-b\n"
                + "    address: 127.0.0.2\n"
                + "    transport: local\n"
                + "    enabled: false\n";
        }
        Files.writeString(path, text);
        return path;
    }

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

    private static Map<String, Object> resourceReport() {
        var report = new LinkedHashMap<String, Object>();
        report.put("cpu", Map.of("usage_percent", 12.5));
        report.put("memory", Map.of("usage_percent", 33.0));
        report.put("disk", Map.of("usage_percent", 44.0));
        report.put("gpu", Map.of("count", 2));
        return report;
    }

    private static Map<String, Object> attackReport() {
        var report = new LinkedHashMap<String, Object>();
        report.put(
            "daily",
            List.of(
                Map.of(
                    "day",
                    "2026-12-27",
                    "attempts",
                    8,
                    "blocked",
                    7,
                    "unique_sources",
                    3
                ),
                Map.of(
                    "day",
                    "2026-12-28",
                    "attempts",
                    12,
                    "blocked",
                    10,
                    "unique_sources",
                    5
                )
            )
        );
        return report;
    }

    private static List<Map<String, Object>> readLines(
        ByteArrayOutputStream output
    ) {
        return output.toString(StandardCharsets.UTF_8)
            .lines()
            .filter(line -> !line.isBlank())
            .map(CODEC::readMap)
            .toList();
    }

    @Test
    void configDefaultsFlagsAndValidation() {
        var env = new LinkedHashMap<String, String>();
        env.put("AIOPS_MACHINE_REGISTRY", "/config/machines.yaml");
        env.put("AIOPS_INCIDENT_API_URL", "https://api.example.invalid/");
        env.put("AIOPS_API_TOKEN", "synthetic-secret-token");
        var defaults = MonitorConfigLoader.load(new String[] {}, env);
        assertThat(defaults.once()).isFalse();
        assertThat(defaults.config().registryPath())
            .isEqualTo("/config/machines.yaml");
        assertThat(defaults.config().apiUrl())
            .isEqualTo("https://api.example.invalid");
        assertThat(defaults.config().tokenEnv())
            .isEqualTo("AIOPS_API_TOKEN");
        assertThat(defaults.config().interval()).isEqualTo(60.0);
        assertThat(defaults.config().attackInterval()).isEqualTo(300.0);
        assertThat(defaults.config().timeout()).isEqualTo(15.0);
        assertThat(defaults.config().windowDays()).isEqualTo(7);
        assertThat(defaults.config().includeResources()).isTrue();
        assertThat(defaults.config().includeAttacks()).isTrue();

        var custom = MonitorConfigLoader.load(
            new String[] {
                "--once",
                "--machine-id",
                "host-a, host-b",
                "--machine-id",
                "host-a",
                "--registry",
                "/tmp/reg.yaml",
                "--api-url",
                "http://api.test",
                "--api-token-env",
                "OTHER_TOKEN",
                "--interval",
                "5",
                "--attack-interval",
                "9",
                "--timeout",
                "2.5",
                "--window-days",
                "3",
                "--resources-only"
            },
            Map.of(
                "OTHER_TOKEN",
                "synthetic-token",
                "AIOPS_MACHINE_REGISTRY",
                "/ignored",
                "AIOPS_API_TOKEN",
                "ignored"
            )
        );
        assertThat(custom.once()).isTrue();
        assertThat(custom.config().machineIds())
            .containsExactly("host-a", "host-b");
        assertThat(custom.config().registryPath())
            .isEqualTo("/tmp/reg.yaml");
        assertThat(custom.config().apiUrl())
            .isEqualTo("http://api.test");
        assertThat(custom.config().windowDays()).isEqualTo(3);
        assertThat(custom.config().includeResources()).isTrue();
        assertThat(custom.config().includeAttacks()).isFalse();
        assertThatThrownBy(() ->
            MonitorConfigLoader.load(new String[] {}, Map.of())
        )
            .isInstanceOf(MonitorConfigException.class)
            .hasMessageContaining("MACHINE_REGISTRY");
        assertThatThrownBy(() ->
            MonitorConfigLoader.load(
                new String[] {"--resources-only", "--attacks-only"},
                env
            )
        )
            .isInstanceOf(MonitorConfigException.class)
            .hasMessageContaining("nothing to collect");
        env.put("AIOPS_MONITOR_INTERVAL_SECONDS", "0");
        assertThatThrownBy(() ->
            MonitorConfigLoader.load(new String[] {}, env)
        )
            .isInstanceOf(MonitorConfigException.class)
            .hasMessageContaining("INTERVAL");
        env.remove("AIOPS_MONITOR_INTERVAL_SECONDS");
        env.put("AIOPS_MONITOR_ATTACK_WINDOW_DAYS", "15");
        assertThatThrownBy(() ->
            MonitorConfigLoader.load(new String[] {}, env)
        )
            .isInstanceOf(MonitorConfigException.class)
            .hasMessageContaining("window_days");
        env.remove("AIOPS_MONITOR_ATTACK_WINDOW_DAYS");
        env.remove("AIOPS_API_TOKEN");
        assertThatThrownBy(() ->
            MonitorConfigLoader.load(new String[] {}, env)
        )
            .isInstanceOf(MonitorConfigException.class)
            .hasMessageContaining("AIOPS_API_TOKEN");
    }

    @Test
    void selectsEnabledMachinesAndResolvesAliases() throws Exception {
        var path = registry("select.yaml", true);
        assertThat(
            MonitoringCollector.selectMachines(path.toString(), List.of())
        )
            .extracting(MachineDefinition::machineId)
            .containsExactly("host-a");
        assertThat(
            MonitoringCollector.selectMachines(
                path.toString(),
                List.of("host-a", "host-a")
            )
        ).hasSize(1);
        assertThatThrownBy(() ->
            MonitoringCollector.selectMachines(
                path.toString(),
                List.of("missing")
            )
        )
            .isInstanceOf(MonitorConfigException.class)
            .hasMessageContaining("machine not found");
        assertThatThrownBy(() ->
            MonitoringCollector.selectMachines(
                path.toString(),
                List.of("host-b")
            )
        )
            .isInstanceOf(MonitorConfigException.class)
            .hasMessageContaining("machine is disabled");
    }

    @Test
    void uploaderPostsReportsAndMapsErrors() throws Exception {
        var transport = new FakeTransport();
        transport.response = json(
            201,
            Map.of("snapshot_id", 1, "idempotent", false)
        );
        var uploader = new MonitorUploaderClient(transport);
        var payload = Map.<String, Object>of("cpu", Map.of("usage_percent", 1));
        var response = uploader.upload(
            "https://api.example.invalid/",
            "/api/v1/machines/host-a/resources",
            payload,
            "super-secret-monitor-token",
            15.0
        );
        assertThat(response).containsEntry("snapshot_id", 1);
        var request = transport.requests.getFirst();
        assertThat(request.uri().toString())
            .isEqualTo(
                "https://api.example.invalid/api/v1/machines/host-a/resources"
            );
        assertThat(request.headers()).containsEntry(
            "Authorization",
            "Bearer super-secret-monitor-token"
        );
        assertThat(CODEC.readMap(request.body()))
            .containsEntry("cpu", Map.of("usage_percent", 1));

        transport.response = json(
            400,
            Map.of("code", "VALIDATION_ERROR", "message", "bad report")
        );
        assertThatThrownBy(() ->
            uploader.upload(
                "https://api.example.invalid",
                "/api/v1/machines/host-a/resources",
                payload,
                "super-secret-monitor-token",
                15.0
            )
        )
            .isInstanceOf(MonitorConfigException.class)
            .hasMessageContaining("VALIDATION_ERROR: bad report");
        var broken = new FakeTransport();
        broken.error = new ApprovalHttpTransportException(
            false,
            "connect",
            new RuntimeException("connect")
        );
        assertThatThrownBy(() ->
            new MonitorUploaderClient(broken).upload(
                "http://api.test",
                "/x",
                payload,
                "token",
                15.0
            )
        )
            .isInstanceOf(MonitorConfigException.class)
            .hasMessageContaining("upload request failed");
        var nonObject = new FakeTransport();
        nonObject.response = json(200, List.of("x"));
        assertThatThrownBy(() ->
            new MonitorUploaderClient(nonObject).upload(
                "http://api.test",
                "/x",
                payload,
                "token",
                15.0
            )
        )
            .isInstanceOf(MonitorConfigException.class)
            .hasMessageContaining("JSON object");
    }

    @Test
    void onceRunsResourcesAndAttacksWithRedactionAndPartialFailure()
        throws Exception {
        var env = Map.of(
            "AIOPS_API_TOKEN",
            "super-secret-monitor-token"
        );
        var config = new MonitorConfig(
            registry("once.yaml", false).toString(),
            "http://api.test",
            "AIOPS_API_TOKEN",
            60.0,
            300.0,
            15.0,
            7,
            List.of(),
            true,
            true
        );
        var uploads = new ArrayList<String>();
        var output = new ByteArrayOutputStream();
        var collector = new MonitoringCollector(
            new PrintStream(output, true, StandardCharsets.UTF_8),
            env,
            (machine, timeout, environ, now) -> resourceReport(),
            (machine, timeout, days, environ, now) -> {
                assertThat(timeout).isGreaterThanOrEqualTo(20.0);
                assertThat(days).isEqualTo(7);
                return attackReport();
            },
            (apiUrl, path, payload, token, timeout) -> {
                uploads.add(path + ":" + token + ":" + timeout);
                if (path.endsWith("/resources")) {
                    return Map.of(
                        "snapshot_id",
                        1,
                        "idempotent",
                        false,
                        "gpu",
                        Map.of("avg_utilization_percent", 25.0)
                    );
                }
                return Map.of(
                    "daily_created",
                    7,
                    "daily_updated",
                    0,
                    "events_created",
                    2,
                    "events_updated",
                    0
                );
            }
        );
        assertThat(collector.runOnce(config, NOW)).isZero();
        var lines = readLines(output);
        assertThat(lines).hasSize(2);
        assertThat(lines.get(0))
            .containsEntry("event", "resources")
            .containsEntry("machine_id", "host-a")
            .containsEntry("ok", true)
            .containsEntry("cpu_usage_percent", 12.5)
            .containsEntry("memory_usage_percent", 33.0)
            .containsEntry("disk_usage_percent", 44.0)
            .containsEntry("gpu_count", 2)
            .containsEntry("gpu_avg_utilization_percent", 25.0)
            .containsEntry("snapshot_id", 1);
        assertThat(lines.get(1))
            .containsEntry("event", "network_attacks")
            .containsEntry("ok", true)
            .containsEntry("today", "2026-12-28")
            .containsEntry("today_attempts", 12)
            .containsEntry("today_blocked", 10)
            .containsEntry("today_unique_sources", 5)
            .containsEntry("daily_created", 7)
            .containsEntry("events_created", 2);
        assertThat(uploads)
            .containsExactly(
                "/api/v1/machines/host-a/resources:super-secret-monitor-token:15.0",
                "/api/v1/machines/host-a/network-attacks:super-secret-monitor-token:20.0"
            );
        assertThat(output.toString(StandardCharsets.UTF_8))
            .doesNotContain("super-secret-monitor-token");

        var failedOutput = new ByteArrayOutputStream();
        var failed = new MonitoringCollector(
            new PrintStream(
                failedOutput,
                true,
                StandardCharsets.UTF_8
            ),
            env,
            (machine, timeout, environ, now) -> {
                throw new MonitorConfigException(
                    "resource failed super-secret-monitor-token"
                );
            },
            (machine, timeout, days, environ, now) -> attackReport(),
            (apiUrl, path, payload, token, timeout) -> {
                if (path.endsWith("/resources")) {
                    return Map.of();
                }
                return Map.of("daily_created", 1);
            }
        );
        assertThat(failed.runOnce(config, NOW)).isEqualTo(1);
        var failedLines = readLines(failedOutput);
        assertThat(failedLines.get(0))
            .containsEntry("ok", false)
            .containsEntry(
                "error",
                "resource failed [REDACTED]"
            );
        assertThat(failedLines.get(1)).containsEntry("ok", true);
        assertThat(failedOutput.toString(StandardCharsets.UTF_8))
            .doesNotContain("super-secret-monitor-token");
    }

    @Test
    void daemonSchedulesResourcesAndAttacksIndependently() throws Exception {
        var env = Map.of("AIOPS_API_TOKEN", "token");
        var config = new MonitorConfig(
            registry("daemon.yaml", false).toString(),
            "http://api.test",
            "AIOPS_API_TOKEN",
            2.0,
            5.0,
            15.0,
            7,
            List.of(),
            true,
            true
        );
        int[] resourceCalls = {0};
        int[] attackCalls = {0};
        var output = new ByteArrayOutputStream();
        var collector = new MonitoringCollector(
            new PrintStream(output, true, StandardCharsets.UTF_8),
            env,
            (machine, timeout, environ, now) -> {
                resourceCalls[0]++;
                return resourceReport();
            },
            (machine, timeout, days, environ, now) -> {
                attackCalls[0]++;
                return attackReport();
            },
            (apiUrl, path, payload, token, timeout) ->
                path.endsWith("/resources")
                    ? Map.of("snapshot_id", 1)
                    : Map.of("daily_created", 1)
        );
        var clock = new StopClock(5.5);
        assertThat(collector.runDaemon(config, clock, clock::now)).isZero();
        assertThat(resourceCalls[0]).isEqualTo(3);
        assertThat(attackCalls[0]).isEqualTo(2);
        assertThat(readLines(output)).hasSize(5);
    }

    @Test
    void cliConfigErrorsAndOnceExecution() throws Exception {
        var output = new ByteArrayOutputStream();
        var missing = MonitoringCollectorCli.run(
            new String[] {"--once"},
            Map.of(),
            new PrintStream(output, true, StandardCharsets.UTF_8),
            new PrintStream(new ByteArrayOutputStream()),
            MonitoringCollectorCli.defaultCollector(
                new PrintStream(new ByteArrayOutputStream()),
                Map.of()
            )
        );
        assertThat(missing).isEqualTo(2);
        var error = CODEC.readMap(
            output.toString(StandardCharsets.UTF_8)
        );
        assertThat(error).containsEntry("event", "monitor_error");
        @SuppressWarnings("unchecked")
        var errorBody = (Map<String, Object>) error.get("error");
        assertThat(errorBody).containsEntry("code", "CONFIG_ERROR");

        var env = Map.of(
            "AIOPS_API_TOKEN",
            "super-secret-monitor-token"
        );
        var onceOutput = new ByteArrayOutputStream();
        var collector = new MonitoringCollector(
            new PrintStream(onceOutput, true, StandardCharsets.UTF_8),
            env,
            (machine, timeout, environ, now) -> resourceReport(),
            (machine, timeout, days, environ, now) -> attackReport(),
            (apiUrl, path, payload, token, timeout) ->
                path.endsWith("/resources")
                    ? Map.of("snapshot_id", 1)
                    : Map.of("daily_created", 1)
        );
        var code = MonitoringCollectorCli.run(
            new String[] {
                "--once",
                "--machine-registry",
                registry("cli.yaml", false).toString(),
                "--api-url",
                "http://api.test"
            },
            env,
            new PrintStream(onceOutput, true, StandardCharsets.UTF_8),
            new PrintStream(new ByteArrayOutputStream()),
            collector
        );
        assertThat(code).isZero();
        assertThat(readLines(onceOutput)).hasSize(2);
        assertThat(onceOutput.toString(StandardCharsets.UTF_8))
            .doesNotContain("super-secret-monitor-token");
    }

    private static final class StopClock
        implements MonitoringCollector.StopEvent {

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
