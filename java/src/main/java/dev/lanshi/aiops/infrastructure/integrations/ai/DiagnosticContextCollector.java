package dev.lanshi.aiops.infrastructure.integrations.ai;

import dev.lanshi.aiops.domain.time.Timestamps;
import dev.lanshi.aiops.infrastructure.execution.runners.CommandResult;
import dev.lanshi.aiops.infrastructure.execution.runners.CommandRunner;
import dev.lanshi.aiops.infrastructure.execution.runners.ProcessCommandRunner;
import dev.lanshi.aiops.infrastructure.execution.runners.RunnerError;
import dev.lanshi.aiops.infrastructure.execution.runners.RunnerSupport;
import java.nio.ByteBuffer;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Read-only diagnostic context collector with fixed argv templates and
 * redacted, byte-bounded output.
 */
public final class DiagnosticContextCollector {

    private record Template(
        String name,
        List<String> argv,
        String kind
    ) {}

    private final double timeoutSeconds;
    private final int maxOutputBytes;
    private final int maxItems;
    private final CommandRunner commandRunner;

    public DiagnosticContextCollector() {
        this(8.0, 4096, 8, new ProcessCommandRunner());
    }

    public DiagnosticContextCollector(
        double timeoutSeconds,
        int maxOutputBytes,
        int maxItems,
        CommandRunner commandRunner
    ) {
        this.timeoutSeconds = timeoutSeconds;
        this.maxOutputBytes = maxOutputBytes;
        this.maxItems = maxItems;
        this.commandRunner = commandRunner == null
            ? new ProcessCommandRunner()
            : commandRunner;
    }

    public Map<String, Object> collect(Map<String, Object> incident) {
        var alert = incident.get("alert") instanceof Map<?, ?> alertMap
            ? alertMap
            : Map.of();
        var labels = alert.get("labels") instanceof Map<?, ?> labelMap
            ? labelMap
            : Map.of();
        var targetValue = incident.get("target") instanceof String text
            ? text
            : "";
        var targetLower = targetValue.toLowerCase(
            java.util.Locale.ROOT
        );
        var explicitTargetType = firstTruthy(
            incident.get("target_type"),
            labels.get("target_type")
        );
        var targetType = explicitTargetType == null
            ? ""
            : String.valueOf(explicitTargetType)
                .toLowerCase(java.util.Locale.ROOT);
        if (targetType.isEmpty()) {
            targetType = targetLower.contains("docker")
                ? "docker"
                : "linux";
        }
        var allTemplates = templates(
            incident,
            alert,
            labels,
            targetType,
            targetLower
        );
        int limit = Math.max(0, maxItems);
        var selected = allTemplates.subList(
            0,
            Math.min(limit, allTemplates.size())
        );
        var results = new ArrayList<Map<String, Object>>();
        for (var template : selected) {
            results.add(runTemplate(template));
        }
        var context = new LinkedHashMap<String, Object>();
        context.put("target_type", targetType);
        context.put(
            "collected_at",
            Timestamps.isoformatZ(Timestamps.utcNow())
        );
        context.put("read_only", true);
        context.put("items", List.copyOf(results));
        context.put("truncated", allTemplates.size() > maxItems);
        return context;
    }

    private List<Template> templates(
        Map<String, Object> incident,
        Map<?, ?> alert,
        Map<?, ?> labels,
        String targetType,
        String targetLower
    ) {
        var service = safeService(
            firstTruthy(
                labels.get("service"),
                incident.get("service")
            )
        );
        var container = safeContainer(
            firstTruthy(
                labels.get("container"),
                alert.get("container")
            )
        );
        var namespace = safeNamespace(
            firstTruthy(
                labels.get("namespace"),
                alert.get("namespace"),
                service
            )
        );
        var items = new ArrayList<Template>();
        if ("docker".equals(targetType)) {
            items.add(
                new Template(
                    "docker_ps",
                    List.of(
                        "docker",
                        "ps",
                        "--format",
                        "{{.Names}}\t{{.Status}}\t{{.Image}}"
                    ),
                    "docker"
                )
            );
            if (container != null) {
                items.add(
                    new Template(
                        "docker_logs",
                        List.of(
                            "docker",
                            "logs",
                            "--tail",
                            "50",
                            container
                        ),
                        "docker"
                    )
                );
            }
            return items;
        }
        if ("kubernetes".equals(targetType)) {
            if (namespace != null) {
                items.add(
                    new Template(
                        "k8s_pods",
                        List.of(
                            "kubectl",
                            "get",
                            "pods",
                            "-n",
                            namespace,
                            "-o",
                            "wide"
                        ),
                        "kubernetes"
                    )
                );
                items.add(
                    new Template(
                        "k8s_events",
                        List.of(
                            "kubectl",
                            "get",
                            "events",
                            "-n",
                            namespace,
                            "--sort-by=.lastTimestamp"
                        ),
                        "kubernetes"
                    )
                );
            }
            return items;
        }
        items.add(
            new Template(
                "linux_uname",
                List.of("uname", "-a"),
                "linux"
            )
        );
        items.add(
            new Template(
                "linux_uptime",
                List.of("uptime"),
                "linux"
            )
        );
        items.add(
            new Template(
                "linux_disk",
                List.of("df", "-h"),
                "linux"
            )
        );
        items.add(
            new Template(
                "linux_memory",
                List.of("free", "-m"),
                "linux"
            )
        );
        if (service != null) {
            items.add(
                new Template(
                    "linux_service_status",
                    List.of(
                        "systemctl",
                        "status",
                        service,
                        "--no-pager",
                        "-n",
                        "20"
                    ),
                    "linux"
                )
            );
            items.add(
                new Template(
                    "linux_service_logs",
                    List.of(
                        "journalctl",
                        "-u",
                        service,
                        "-n",
                        "50",
                        "--no-pager"
                    ),
                    "linux"
                )
            );
        }
        return items;
    }

    private Map<String, Object> runTemplate(Template template) {
        var entry = new LinkedHashMap<String, Object>();
        entry.put("name", template.name());
        entry.put("kind", template.kind());
        entry.put("argv", template.argv());
        entry.put("ok", false);
        entry.put("exit_code", null);
        entry.put("output", "");
        CommandResult completed;
        try {
            completed = commandRunner.run(
                template.argv(),
                timeoutSeconds
            );
        } catch (RunnerError error) {
            entry.put("error", errorLabel(error));
            return entry;
        } catch (RuntimeException exception) {
            entry.put("error", errorLabel(exception));
            return entry;
        }
        int exitCode = completed.exitCode();
        var stdout = completed.stdout() == null
            ? ""
            : completed.stdout();
        var stderr = completed.stderr() == null
            ? ""
            : completed.stderr();
        var raw = stderr.isEmpty()
            ? stdout
            : stdout.isEmpty() ? stderr : stdout + "\n" + stderr;
        var output = RunnerSupport.cleanOutput(
            raw,
            Math.max(1, maxOutputBytes / 4)
        );
        entry.put("ok", exitCode == 0);
        entry.put("exit_code", exitCode);
        entry.put("output", truncateUtf8(output, maxOutputBytes));
        return entry;
    }

    private static String errorLabel(RuntimeException exception) {
        if (exception instanceof RunnerError error) {
            if ("RUNNER_TIMEOUT".equals(error.code())) {
                return "timeout";
            }
            if ("RUNNER_UNAVAILABLE".equals(error.code())) {
                return "unavailable";
            }
        }
        if (RunnerSupport.nameContains(exception, "timeout")) {
            return "timeout";
        }
        if (
            RunnerSupport.nameContains(exception, "filenotfound")
                || RunnerSupport.nameContains(exception, "unavailable")
        ) {
            return "unavailable";
        }
        return exception.getClass().getSimpleName();
    }

    private static Object firstTruthy(Object... values) {
        for (var value : values) {
            if (value == null) {
                continue;
            }
            if (value instanceof String text && text.isEmpty()) {
                continue;
            }
            if (value instanceof Boolean bool && !bool) {
                continue;
            }
            if (value instanceof Number number && number.doubleValue() == 0.0) {
                continue;
            }
            return value;
        }
        return null;
    }

    private static String safeService(Object value) {
        if (!(value instanceof String text)) {
            return null;
        }
        try {
            return RunnerSupport.validateService(text.strip());
        } catch (RunnerError error) {
            return null;
        }
    }

    private static String safeContainer(Object value) {
        if (!(value instanceof String text)) {
            return null;
        }
        try {
            return RunnerSupport.validateContainer(text.strip());
        } catch (RunnerError error) {
            return null;
        }
    }

    private static String safeNamespace(Object value) {
        if (!(value instanceof String text)) {
            return null;
        }
        try {
            return RunnerSupport.validateK8sName(
                text.strip(),
                "namespace"
            );
        } catch (RunnerError error) {
            return null;
        }
    }

    private static String truncateUtf8(String text, int maxBytes) {
        var bytes = text.getBytes(StandardCharsets.UTF_8);
        if (bytes.length <= maxBytes) {
            return text;
        }
        try {
            var decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.IGNORE)
                .onUnmappableCharacter(CodingErrorAction.IGNORE);
            return decoder.decode(
                ByteBuffer.wrap(bytes, 0, maxBytes)
            ).toString();
        } catch (java.nio.charset.CharacterCodingException exception) {
            throw new IllegalStateException(
                "UTF-8 truncation failed",
                exception
            );
        }
    }
}
