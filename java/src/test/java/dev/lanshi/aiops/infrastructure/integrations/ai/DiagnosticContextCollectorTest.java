package dev.lanshi.aiops.infrastructure.integrations.ai;

import static org.assertj.core.api.Assertions.assertThat;

import dev.lanshi.aiops.infrastructure.execution.runners.CommandResult;
import dev.lanshi.aiops.infrastructure.execution.runners.CommandRunner;
import dev.lanshi.aiops.infrastructure.execution.runners.RunnerError;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class DiagnosticContextCollectorTest {

    @Test
    void usesFixedArgvAndRedactsOutput() {
        var calls = new ArrayList<Map.Entry<List<String>, Double>>();
        CommandRunner runner = (argv, timeout) -> {
            calls.add(Map.entry(List.copyOf(argv), timeout));
            if ("systemctl".equals(argv.getFirst())) {
                return new CommandResult(
                    0,
                    "active (running) password=supersecretpossword",
                    ""
                );
            }
            if ("journalctl".equals(argv.getFirst())) {
                return new CommandResult(0, "log line", "");
            }
            if ("df".equals(argv.getFirst())) {
                throw new RunnerError(
                    "RUNNER_UNAVAILABLE",
                    "Command unavailable"
                );
            }
            return new CommandResult(0, "ok", "");
        };
        var collector = new DiagnosticContextCollector(
            3.0,
            256,
            8,
            runner
        );
        var incident = new LinkedHashMap<String, Object>();
        incident.put("target", "localhost");
        incident.put("service", "payments");
        incident.put(
            "alert",
            Map.of("labels", Map.of("service", "payments"))
        );
        var context = collector.collect(incident);
        assertThat(context)
            .containsEntry("read_only", true)
            .containsEntry("target_type", "linux")
            .containsEntry("truncated", false);
        assertThat(context.get("collected_at")).isNotNull();
        var commands = calls.stream()
            .map(Map.Entry::getKey)
            .toList();
        assertThat(commands).contains(
            List.of("uname", "-a"),
            List.of(
                "systemctl",
                "status",
                "payments",
                "--no-pager",
                "-n",
                "20"
            ),
            List.of(
                "journalctl",
                "-u",
                "payments",
                "-n",
                "50",
                "--no-pager"
            )
        );
        assertThat(calls).allSatisfy(entry ->
            assertThat(entry.getValue()).isEqualTo(3.0)
        );
        @SuppressWarnings("unchecked")
        var items = (List<Map<String, Object>>) context.get("items");
        var status = items.stream()
            .filter(item ->
                "linux_service_status".equals(item.get("name"))
            )
            .findFirst()
            .orElseThrow();
        var statusOutput = String.valueOf(status.get("output"));
        assertThat(statusOutput)
            .doesNotContain("supersecretpossword")
            .contains("REDACTED");
        var disk = items.stream()
            .filter(item -> "linux_disk".equals(item.get("name")))
            .findFirst()
            .orElseThrow();
        assertThat(disk)
            .containsEntry("ok", false)
            .containsEntry("error", "unavailable");
    }

    @Test
    void selectsDockerKubernetesAndTruncatesItems() {
        CommandRunner runner = (argv, timeout) ->
            new CommandResult(0, "ok", "");
        var collector = new DiagnosticContextCollector(
            2.0,
            256,
            8,
            runner
        );
        var docker = collector.collect(
            Map.of(
                "target",
                "docker-host",
                "alert",
                Map.of(
                    "labels",
                    Map.of(
                        "target_type",
                        "docker",
                        "container",
                        "web-1"
                    )
                )
            )
        );
        assertThat(docker).containsEntry("target_type", "docker");
        @SuppressWarnings("unchecked")
        var dockerItems = (List<Map<String, Object>>) docker.get("items");
        var dockerCommands = dockerItems.stream()
            .map(item -> (List<String>) item.get("argv"))
            .toList();
        assertThat(dockerCommands).contains(
            List.of("docker", "logs", "--tail", "50", "web-1")
        );

        var k8s = collector.collect(
            Map.of(
                "target",
                "k8s-host",
                "service",
                "payments",
                "alert",
                Map.of(
                    "labels",
                    Map.of(
                        "target_type",
                        "kubernetes",
                        "namespace",
                        "payments"
                    )
                )
            )
        );
        @SuppressWarnings("unchecked")
        var k8sItems = (List<Map<String, Object>>) k8s.get("items");
        assertThat(
            k8sItems.stream()
                .map(item -> (List<String>) item.get("argv"))
                .toList()
        ).contains(
            List.of(
                "kubectl",
                "get",
                "pods",
                "-n",
                "payments",
                "-o",
                "wide"
            )
        );

        var truncated = new DiagnosticContextCollector(
            2.0,
            256,
            2,
            runner
        ).collect(
            Map.of(
                "target",
                "localhost",
                "service",
                "payments"
            )
        );
        assertThat(truncated).containsEntry("truncated", true);
        @SuppressWarnings("unchecked")
        var truncatedItems = (List<Map<String, Object>>) truncated.get(
            "items"
        );
        assertThat(truncatedItems).hasSize(2);
    }
}
