package dev.lanshi.aiops.workers.monitoring;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.lanshi.aiops.infrastructure.config.MachineDefinition;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class MonitoringInfrastructureTest {

    private static final Instant NOW = Instant.parse(
        "2026-12-28T12:00:00Z"
    );
    private static final String RESOURCE_OUTPUT = """
        ===HOST===
        monitor-host
        ===KERNEL===
        Linux 6.8.0-test
        ===NPROC===
        8
        ===LOAD===
        1.50 0.75 0.25 1/100 12345
        ===UPTIME===
        7200.5 14000.0
        ===MEM===
        MemTotal:       16384000 kB
        MemFree:         2048000 kB
        MemAvailable:    8192000 kB
        Buffers:          100000 kB
        Cached:          2000000 kB
        SwapTotal:       2097152 kB
        SwapFree:        1048576 kB
        ===CPU1===
        cpu  100 0 50 850 0 0 0 0 0 0
        ===CPU2===
        cpu  120 0 60 920 0 0 0 0 0 0
        ===DISK===
        /dev/sda1 107374182400 42949672960 64424509440 40% /
        ===NET===
        Inter-|   Receive                                                |  Transmit
         face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
            lo: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0
          eth0: 1000 10 1 0 0 0 0 0 2000 20 2 0 0 0 0 0
        ===GPU===
        0, NVIDIA GeForce RTX 5060 Ti, 16384, 4096, 25, 42.5
        """;
    private static final String ATTACK_OUTPUT = """
        ===UFW===
        2026-12-28T01:00:00.000000+00:00 host kernel: [UFW BLOCK] IN=eth0 SRC=8.8.8.8 DST=10.0.0.2 PROTO=TCP SPT=12345 DPT=22
        2026-12-28T01:01:00.000000+00:00 host kernel: [UFW BLOCK] IN=eth0 SRC=192.168.1.5 DST=10.0.0.2 PROTO=TCP SPT=12345 DPT=22
        2026-12-28T01:02:00.000000+00:00 host kernel: [UFW BLOCK] IN=eth0 SRC=1.1.1.1 DST=10.0.0.2 PROTO=TCP SPT=12345 DPT=443
        Dec 27 00:00:10 remote kernel: [UFW BLOCK] IN=eth0 SRC=9.9.9.9 DST=10.0.0.2 PROTO=TCP SPT=12345 DPT=3389
        ===AUTH===
        2026-12-28T02:00:00.000000+00:00 host sshd[123]: Failed password for invalid user root from 8.8.8.8 port 2222 ssh2
        2026-12-28T02:01:00.000000+00:00 host sshd[123]: Failed password for root from 127.0.0.1 port 2222 ssh2
        """;

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object value) {
        return (Map<String, Object>) value;
    }

    private static MachineDefinition machine(
        String transport,
        String sshUser,
        int sshPort,
        String sshKeyEnv
    ) {
        return new MachineDefinition(
            "host-a",
            "host-a",
            "host-a.example.invalid",
            transport,
            null,
            List.of(),
            List.of(),
            true,
            null,
            sshUser,
            sshPort,
            sshKeyEnv,
            null,
            null
        );
    }

    @Test
    void parsesResourceOutputIntoBoundedHardwareMetrics() {
        var payload = MonitoringInfrastructure.parseResourceOutput(
            RESOURCE_OUTPUT,
            NOW,
            "ssh"
        );
        assertThat(payload)
            .containsEntry("schema_version", 1)
            .containsEntry("hostname", "monitor-host")
            .containsEntry("kernel", "Linux 6.8.0-test")
            .containsEntry("source", "ssh")
            .containsEntry("uptime_seconds", 7200.5);
        assertThat(payload).doesNotContainKey("workplace");
        var cpu = map(payload.get("cpu"));
        assertThat(cpu)
            .containsEntry("cores", 8)
            .containsEntry("load_1", 1.5)
            .containsEntry("load_5", 0.75)
            .containsEntry("load_15", 0.25)
            .containsEntry("usage_percent", 30.0);
        var memory = map(payload.get("memory"));
        assertThat(memory)
            .containsEntry("total_bytes", 16384000L * 1024)
            .containsEntry(
                "used_bytes",
                (16384000L - 8192000L) * 1024
            )
            .containsEntry("usage_percent", 50.0)
            .containsEntry("swap_usage_percent", 50.0);
        var disk = map(payload.get("disk"));
        assertThat(disk)
            .containsEntry("total_bytes", 107374182400L)
            .containsEntry("usage_percent", 40.0)
            .containsEntry("mount_point", "/");
        var network = map(payload.get("network"));
        assertThat(network)
            .containsEntry("rx_bytes_total", 1000L)
            .containsEntry("tx_bytes_total", 2000L);
        @SuppressWarnings("unchecked")
        var interfaces = (List<Map<String, Object>>) network.get(
            "interfaces"
        );
        assertThat(interfaces)
            .extracting(item -> item.get("name"))
            .containsExactly("eth0");
        var gpu = map(payload.get("gpu"));
        assertThat(gpu)
            .containsEntry("available", true)
            .containsEntry("count", 1);
        @SuppressWarnings("unchecked")
        var devices = (List<Map<String, Object>>) gpu.get("devices");
        assertThat(devices.getFirst())
            .containsEntry("temperature_c", 42.5);
    }

    @Test
    void parsesAttackLogsFiltersPrivateSourcesAndBuildsDailyEvents() {
        var payload = MonitoringInfrastructure.parseAttackLogs(
            ATTACK_OUTPUT,
            NOW,
            7,
            "host-a",
            "ssh",
            100
        );
        assertThat(payload)
            .containsEntry("schema_version", 1)
            .containsEntry("window_days", 7);
        @SuppressWarnings("unchecked")
        var daily = (List<Map<String, Object>>) payload.get("daily");
        assertThat(daily).hasSize(7);
        var today = daily.getLast();
        assertThat(today)
            .containsEntry("day", "2026-12-28")
            .containsEntry("attempts", 3)
            .containsEntry("blocked", 3)
            .containsEntry("unique_sources", 2);
        assertThat((List<String>) today.get("source_ips"))
            .containsExactly("8.8.8.8", "1.1.1.1");
        assertThat(map(today.get("by_type")))
            .containsEntry("ssh_auth_failure", 1)
            .containsEntry("ufw_block", 2);
        assertThat(map(today.get("by_sensor")))
            .containsEntry("sshd", 1)
            .containsEntry("ufw", 2);
        @SuppressWarnings("unchecked")
        var events = (List<Map<String, Object>>) payload.get("events");
        assertThat(events).isNotEmpty();
        var rendered = new dev.lanshi.aiops.infrastructure.json.JsonCodec(
            tools.jackson.databind.json.JsonMapper.builder().build()
        ).write(events);
        assertThat(rendered)
            .doesNotContain("192.168.")
            .doesNotContain("127.0.0.1");
        assertThat(events)
            .allMatch(item -> "blocked".equals(item.get("action")));
        assertThat(events)
            .anyMatch(item ->
                String.valueOf(item.get("external_id"))
                    .startsWith("collector:host-a:2026-12-28:")
            );
    }

    @Test
    void collectorUsesFixedScriptsAndInjectedRunner() {
        var machine = machine(
            "ssh",
            null,
            0,
            null
        );
        var calls = new ArrayList<Map<String, Object>>();
        MonitoringInfrastructure.ScriptRunner runner = (
            definition,
            script,
            timeout,
            environment
        ) -> {
            calls.add(
                Map.of(
                    "machine_id",
                    definition.machineId(),
                    "script",
                    script,
                    "timeout",
                    timeout
                )
            );
            if (MonitoringInfrastructure.RESOURCE_SCRIPT.equals(script)) {
                return new MonitoringInfrastructure.CommandResult(
                    0,
                    RESOURCE_OUTPUT,
                    ""
                );
            }
            if (MonitoringInfrastructure.ATTACK_LOG_SCRIPT.equals(script)) {
                return new MonitoringInfrastructure.CommandResult(
                    0,
                    ATTACK_OUTPUT,
                    ""
                );
            }
            return new MonitoringInfrastructure.CommandResult(
                1,
                "",
                "unexpected script"
            );
        };
        var resources = MonitoringInfrastructure.collectResources(
            machine,
            15.0,
            Map.of(),
            runner,
            NOW
        );
        var attacks = MonitoringInfrastructure.collectNetworkAttacks(
            machine,
            20.0,
            7,
            Map.of(),
            runner,
            NOW
        );
        assertThat(resources).containsEntry("hostname", "monitor-host");
        @SuppressWarnings("unchecked")
        var daily = (List<Map<String, Object>>) attacks.get("daily");
        assertThat(daily.getLast()).containsEntry("attempts", 3);
        assertThat(calls).hasSize(2);
        assertThat(calls.get(0))
            .containsEntry("machine_id", "host-a")
            .containsEntry(
                "script",
                MonitoringInfrastructure.RESOURCE_SCRIPT
            );
        assertThat(calls.get(1))
            .containsEntry(
                "script",
                MonitoringInfrastructure.ATTACK_LOG_SCRIPT
            );
        assertThat(MonitoringInfrastructure.RESOURCE_SCRIPT)
            .contains("nvidia-smi")
            .doesNotContain("curl");
        assertThat(MonitoringInfrastructure.ATTACK_LOG_SCRIPT)
            .contains("UFW");

        assertThatThrownBy(() ->
            MonitoringInfrastructure.collectResources(
                machine,
                15.0,
                Map.of(),
                (definition, script, timeout, environment) ->
                    new MonitoringInfrastructure.CommandResult(
                        255,
                        "",
                        "Permission denied"
                    ),
                NOW
            )
        )
            .isInstanceOf(MonitoringException.class)
            .hasMessageContaining("monitoring command failed");
    }

    @Test
    void sshCommandUsesStrictHostKeysAndKeyEnvironment() {
        var machine = machine(
            "ssh",
            "ops",
            2222,
            "AIOPS_TEST_KEY"
        );
        var env = new LinkedHashMap<String, String>();
        env.put("AIOPS_TEST_KEY", "/tmp/test-key");
        env.put("AIOPS_SSH_KNOWN_HOSTS", "/tmp/known_hosts");
        env.put("PATH", "/usr/bin");
        var command = MonitoringInfrastructure.buildSshCommand(
            machine,
            env
        );
        assertThat(command.argv())
            .contains(
                "BatchMode=yes",
                "StrictHostKeyChecking=yes",
                "UserKnownHostsFile=/tmp/known_hosts",
                "ops@host-a.example.invalid",
                "/tmp/test-key",
                "sh -s"
            );
        assertThat(command.argv().getFirst()).isEqualTo("ssh");
        assertThat(command.argv().getLast()).isEqualTo("sh -s");
        assertThat(command.environment())
            .containsEntry("PATH", "/usr/bin");
        assertThatThrownBy(() ->
            MonitoringInfrastructure.buildSshCommand(
                machine,
                Map.of("PATH", "/usr/bin")
            )
        )
            .isInstanceOf(MonitoringException.class)
            .hasMessageContaining("AIOPS_TEST_KEY");
    }
}
