package dev.lanshi.aiops.workers.monitoring;

import dev.lanshi.aiops.domain.time.Timestamps;
import dev.lanshi.aiops.infrastructure.config.MachineConfigException;
import dev.lanshi.aiops.infrastructure.config.MachineDefinition;
import dev.lanshi.aiops.infrastructure.config.MachineRegistryLoader;
import dev.lanshi.aiops.infrastructure.integrations.approvals.NotificationTemplates;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import dev.lanshi.aiops.infrastructure.security.Redactor;
import java.io.PrintStream;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.function.DoubleSupplier;
import tools.jackson.databind.json.JsonMapper;

/**
 * Read-only monitoring collector orchestration: machine selection, resource
 * and network-attack collection, upload, one-shot run and daemon scheduling.
 */
public final class MonitoringCollector {

    public static final int EXIT_OK = 0;
    public static final int EXIT_RUNTIME = 1;
    public static final int EXIT_USAGE = 2;
    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );

    @FunctionalInterface
    public interface ResourceCollector {

        Map<String, Object> collect(
            MachineDefinition machine,
            double timeout,
            Map<String, String> environment,
            Instant now
        );
    }

    @FunctionalInterface
    public interface AttackCollector {

        Map<String, Object> collect(
            MachineDefinition machine,
            double timeout,
            int windowDays,
            Map<String, String> environment,
            Instant now
        );
    }

    @FunctionalInterface
    public interface MonitorUpload {

        Map<String, Object> upload(
            String apiUrl,
            String path,
            Map<String, Object> payload,
            String token,
            double timeout
        );
    }

    public interface StopEvent {

        boolean isSet();

        boolean waitFor(double seconds);
    }

    private final PrintStream output;
    private final Map<String, String> environment;
    private final ResourceCollector resourceCollector;
    private final AttackCollector attackCollector;
    private final MonitorUpload uploader;

    public MonitoringCollector(
        PrintStream output,
        Map<String, String> environment,
        ResourceCollector resourceCollector,
        AttackCollector attackCollector,
        MonitorUpload uploader
    ) {
        this.output = output;
        this.environment = environment == null
            ? Map.of()
            : environment;
        this.resourceCollector = resourceCollector;
        this.attackCollector = attackCollector;
        this.uploader = uploader;
    }

    public static List<MachineDefinition> selectMachines(
        String registryPath,
        List<String> machineIds
    ) {
        var registry = MachineRegistryLoader.load(
            Path.of(registryPath)
        );
        if (machineIds == null || machineIds.isEmpty()) {
            return registry.machines().stream()
                .filter(MachineDefinition::enabled)
                .toList();
        }
        var selected = new ArrayList<MachineDefinition>();
        var seen = new LinkedHashSet<String>();
        for (var identifier : machineIds) {
            var machine = registry.resolve(identifier);
            if (machine == null) {
                throw new MonitorConfigException(
                    "machine not found in registry: " + identifier
                );
            }
            if (!machine.enabled()) {
                throw new MonitorConfigException(
                    "machine is disabled: " + machine.machineId()
                );
            }
            if (seen.add(machine.machineId())) {
                selected.add(machine);
            }
        }
        return selected;
    }

    public List<Map<String, Object>> runCycle(
        MonitorConfig config,
        boolean includeResources,
        boolean includeAttacks,
        Instant now
    ) {
        var token = environment.get(config.tokenEnv());
        token = token == null ? "" : token;
        var machines = selectMachines(
            config.registryPath(),
            config.machineIds()
        );
        var results = new ArrayList<Map<String, Object>>();
        var current = now == null ? Timestamps.utcNow() : now;
        for (var machine : machines) {
            if (includeResources) {
                var entry = new LinkedHashMap<String, Object>();
                entry.put("event", "resources");
                entry.put("machine_id", machine.machineId());
                try {
                    var report = resourceCollector.collect(
                        machine,
                        config.timeout(),
                        environment,
                        current
                    );
                    var uploaded = uploader.upload(
                        config.apiUrl(),
                        "/api/v1/machines/"
                            + NotificationTemplates.truncate(
                                machine.machineId(),
                                128
                            )
                            + "/resources",
                        report,
                        token,
                        Math.min(config.timeout(), 15.0)
                    );
                    entry.put("ok", true);
                    entry.put(
                        "cpu_usage_percent",
                        requiredNested(
                            report,
                            "cpu",
                            "usage_percent"
                        )
                    );
                    entry.put(
                        "memory_usage_percent",
                        requiredNested(
                            report,
                            "memory",
                            "usage_percent"
                        )
                    );
                    entry.put(
                        "disk_usage_percent",
                        requiredNested(
                            report,
                            "disk",
                            "usage_percent"
                        )
                    );
                    entry.put(
                        "gpu_count",
                        requiredNested(report, "gpu", "count")
                    );
                    entry.put(
                        "gpu_avg_utilization_percent",
                        uploaded.get("gpu") instanceof Map<?, ?> gpu
                            ? gpu.get("avg_utilization_percent")
                            : null
                    );
                    entry.put("snapshot_id", uploaded.get("snapshot_id"));
                    entry.put("idempotent", uploaded.get("idempotent"));
                } catch (RuntimeException exception) {
                    entry.put("ok", false);
                    entry.put(
                        "error",
                        safeError(exception, token)
                    );
                }
                results.add(entry);
            }
            if (includeAttacks) {
                var entry = new LinkedHashMap<String, Object>();
                entry.put("event", "network_attacks");
                entry.put("machine_id", machine.machineId());
                try {
                    var timeout = Math.max(config.timeout(), 20.0);
                    var report = attackCollector.collect(
                        machine,
                        timeout,
                        config.windowDays(),
                        environment,
                        current
                    );
                    var uploaded = uploader.upload(
                        config.apiUrl(),
                        "/api/v1/machines/"
                            + NotificationTemplates.truncate(
                                machine.machineId(),
                                128
                            )
                            + "/network-attacks",
                        report,
                        token,
                        Math.min(timeout, 30.0)
                    );
                    if (!(report.get("daily") instanceof List<?> daily)) {
                        throw new MonitorConfigException(
                            "monitoring report missing daily"
                        );
                    }
                    Map<?, ?> today = Map.of();
                    if (!daily.isEmpty() && daily.getLast() instanceof Map<?, ?> last) {
                        today = last;
                    }
                    entry.put("ok", true);
                    entry.put("today", today.get("day"));
                    entry.put(
                        "today_attempts",
                        today.containsKey("attempts")
                            ? today.get("attempts")
                            : 0
                    );
                    entry.put(
                        "today_blocked",
                        today.containsKey("blocked")
                            ? today.get("blocked")
                            : 0
                    );
                    entry.put(
                        "today_unique_sources",
                        today.containsKey("unique_sources")
                            ? today.get("unique_sources")
                            : 0
                    );
                    entry.put(
                        "daily_created",
                        uploaded.get("daily_created")
                    );
                    entry.put(
                        "daily_updated",
                        uploaded.get("daily_updated")
                    );
                    entry.put(
                        "events_created",
                        uploaded.get("events_created")
                    );
                    entry.put(
                        "events_updated",
                        uploaded.get("events_updated")
                    );
                } catch (RuntimeException exception) {
                    entry.put("ok", false);
                    entry.put(
                        "error",
                        safeError(exception, token)
                    );
                }
                results.add(entry);
            }
        }
        return results;
    }

    public int runOnce(MonitorConfig config, Instant now) {
        var token = environment.getOrDefault(config.tokenEnv(), "");
        List<Map<String, Object>> results;
        try {
            results = runCycle(
                config,
                config.includeResources(),
                config.includeAttacks(),
                now
            );
        } catch (
            MonitorConfigException | MachineConfigException exception
        ) {
            emitMonitorError(
                "CONFIG_ERROR",
                exception.getMessage(),
                token
            );
            return EXIT_RUNTIME;
        }
        boolean ok = true;
        for (var entry : results) {
            emitEntry(entry, token);
            if (!Boolean.TRUE.equals(entry.get("ok"))) {
                ok = false;
            }
        }
        return ok ? EXIT_OK : EXIT_RUNTIME;
    }

    public int runDaemon(
        MonitorConfig config,
        StopEvent stopEvent,
        DoubleSupplier clock
    ) {
        var token = environment.getOrDefault(config.tokenEnv(), "");
        double nextResources = 0.0;
        double nextAttacks = 0.0;
        while (!stopEvent.isSet()) {
            double now = clock.getAsDouble();
            boolean includeResources = config.includeResources()
                && now >= nextResources;
            boolean includeAttacks = config.includeAttacks()
                && now >= nextAttacks;
            if (includeResources || includeAttacks) {
                try {
                    var results = runCycle(
                        config,
                        includeResources,
                        includeAttacks,
                        null
                    );
                    for (var entry : results) {
                        emitEntry(entry, token);
                    }
                } catch (RuntimeException exception) {
                    emitMonitorError(
                        "CYCLE_ERROR",
                        exception.getMessage(),
                        token
                    );
                }
                if (includeResources) {
                    nextResources = clock.getAsDouble()
                        + config.interval();
                }
                if (includeAttacks) {
                    nextAttacks = clock.getAsDouble()
                        + config.attackInterval();
                }
            }
            var upcoming = new ArrayList<Double>();
            if (config.includeResources()) {
                upcoming.add(nextResources);
            }
            if (config.includeAttacks()) {
                upcoming.add(nextAttacks);
            }
            double wait = upcoming.isEmpty()
                ? 60.0
                : Math.max(
                    0.1,
                    upcoming.stream()
                        .mapToDouble(Double::doubleValue)
                        .min()
                        .orElse(60.0)
                        - clock.getAsDouble()
                );
            if (stopEvent.waitFor(wait)) {
                break;
            }
        }
        return EXIT_OK;
    }

    private static Object requiredNested(
        Map<String, Object> report,
        String section,
        String key
    ) {
        if (
            !(report.get(section) instanceof Map<?, ?> map)
                || !map.containsKey(key)
        ) {
            throw new MonitorConfigException(
                "monitoring report missing " + section + "." + key
            );
        }
        return map.get(key);
    }

    private void emitEntry(
        Map<String, Object> entry,
        String token
    ) {
        writeSafe(entry, token);
    }

    private void emitMonitorError(
        String code,
        String message,
        String token
    ) {
        var error = new LinkedHashMap<String, Object>();
        error.put("code", code);
        error.put("message", safeError(message, token));
        var body = new LinkedHashMap<String, Object>();
        body.put("event", "monitor_error");
        body.put("ok", false);
        body.put("error", error);
        writeSafe(body, token);
    }

    private void writeSafe(
        Map<String, Object> payload,
        String token
    ) {
        var rendered = CODEC.write(payload);
        if (token != null && !token.isEmpty()) {
            rendered = rendered.replace(token, "[REDACTED]");
        }
        output.println(rendered);
        output.flush();
    }

    private static String safeError(Throwable error, String token) {
        var text = error.getMessage() == null
            ? error.getClass().getSimpleName()
            : error.getMessage();
        text = Redactor.redactText(text, 300);
        if (token != null && !token.isEmpty()) {
            text = text.replace(token, "[REDACTED]");
        }
        return text;
    }

    private static String safeError(String message, String token) {
        var text = message == null ? "" : message;
        return safeError(new MonitorConfigException(text), token);
    }
}
