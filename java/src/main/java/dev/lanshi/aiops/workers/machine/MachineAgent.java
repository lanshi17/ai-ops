package dev.lanshi.aiops.workers.machine;

import dev.lanshi.aiops.infrastructure.integrations.approvals.NotificationTemplates;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import dev.lanshi.aiops.infrastructure.security.Redactor;
import java.io.PrintStream;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.function.ToIntFunction;
import java.util.function.DoubleSupplier;
import tools.jackson.databind.json.JsonMapper;

/**
 * Container-friendly machine agent loop: report upload and heartbeat cycles.
 */
public final class MachineAgent {

    public static final int EXIT_OK = 0;
    public static final int EXIT_RUNTIME = 1;
    public static final int EXIT_USAGE = 2;
    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );
    private static final List<String> REPORT_COUNT_KEYS = List.of(
        "scanned",
        "managed",
        "ignored",
        "duplicate",
        "unmanaged",
        "unreadable",
        "manifest_ok",
        "duplicate_groups",
        "unreviewed_duplicate_groups"
    );

    @FunctionalInterface
    public interface ReportUploader {

        Map<String, Object> upload(
            Map<String, Object> report,
            String apiUrl,
            String token,
            double timeout
        );
    }

    @FunctionalInterface
    public interface IncidentEmitter {

        Map<String, Object> emit(
            List<Map<String, Object>> incidents,
            String apiUrl,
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
    private final Function<
        MachineReportRequest,
        Map<String, Object>
    > reportBuilder;
    private final ReportUploader reportUploader;
    private final Function<
        Map<String, Object>,
        List<Map<String, Object>>
    > auditBuilder;
    private final IncidentEmitter incidentEmitter;
    private final HeartbeatSender heartbeatSender;

    public MachineAgent(
        PrintStream output,
        Map<String, String> environment
    ) {
        var builder = new MachineReportBuilder();
        var uploader = new MachineReportUploader();
        this.output = output;
        this.environment = environment == null
            ? Map.of()
            : environment;
        this.reportBuilder = builder::build;
        this.reportUploader = uploader::uploadReport;
        this.auditBuilder = MachineReportAuditIncidents::build;
        this.incidentEmitter = uploader::emitIncidents;
        this.heartbeatSender = new MachineHeartbeatClient();
    }

    public MachineAgent(
        PrintStream output,
        Map<String, String> environment,
        Function<MachineReportRequest, Map<String, Object>> reportBuilder,
        ReportUploader reportUploader,
        Function<Map<String, Object>, List<Map<String, Object>>> auditBuilder,
        IncidentEmitter incidentEmitter,
        HeartbeatSender heartbeatSender
    ) {
        this.output = output;
        this.environment = environment == null
            ? Map.of()
            : environment;
        this.reportBuilder = reportBuilder;
        this.reportUploader = reportUploader;
        this.auditBuilder = auditBuilder;
        this.incidentEmitter = incidentEmitter;
        this.heartbeatSender = heartbeatSender;
    }

    public int runReportCycle(AgentConfig config) {
        String token = "";
        try {
            token = token(config);
            var request = new MachineReportRequest(
                config.machineId(),
                List.of(),
                config.manifestPath(),
                config.policyPath(),
                config.hostCatalogPath(),
                config.machineRegistry(),
                3,
                true,
                null,
                null,
                true
            );
            var report = reportBuilder.apply(request);
            var upload = reportUploader.upload(
                report,
                config.apiUrl(),
                token,
                config.requestTimeout()
            );
            var incidents = auditBuilder.apply(report);
            var incidentResult = incidentEmitter.emit(
                incidents,
                config.apiUrl(),
                token,
                config.requestTimeout()
            );
            emitReportEvent(config, report, upload, incidentResult, token);
            return EXIT_OK;
        } catch (MachineUploadException exception) {
            emitFailEvent(
                "report_error",
                config,
                exception.code(),
                exception.message(),
                exception.statusCode(),
                token
            );
            return EXIT_RUNTIME;
        } catch (RuntimeException exception) {
            emitFailEvent(
                "report_error",
                config,
                "REPORT_ERROR",
                exception.getMessage(),
                null,
                token
            );
            return EXIT_RUNTIME;
        }
    }

    public int runHeartbeatCycle(AgentConfig config) {
        String token = "";
        try {
            token = token(config);
            var body = heartbeatSender.send(
                config.machineId(),
                config.apiUrl(),
                token,
                config.requestTimeout()
            );
            var event = new LinkedHashMap<String, Object>();
            event.put("event", "heartbeat");
            event.put(
                "machine_id",
                NotificationTemplates.isTruthy(body.get("machine_id"))
                    ? body.get("machine_id")
                    : config.machineId()
            );
            event.put("ok", true);
            event.put("status", body.get("status"));
            event.put("last_seen_at", body.get("last_seen_at"));
            writeSafe(event, token);
            return EXIT_OK;
        } catch (MachineUploadException exception) {
            emitFailEvent(
                "heartbeat_error",
                config,
                exception.code(),
                exception.message(),
                exception.statusCode(),
                token
            );
            return EXIT_RUNTIME;
        } catch (RuntimeException exception) {
            emitFailEvent(
                "heartbeat_error",
                config,
                "HEARTBEAT_ERROR",
                exception.getMessage(),
                null,
                token
            );
            return EXIT_RUNTIME;
        }
    }

    public int runOnce(AgentConfig config) {
        int reportCode = runReportCycle(config);
        int heartbeatCode = runHeartbeatCycle(config);
        return reportCode == EXIT_OK && heartbeatCode == EXIT_OK
            ? EXIT_OK
            : EXIT_RUNTIME;
    }

    public int runDaemon(
        AgentConfig config,
        StopEvent stopEvent,
        DoubleSupplier clock,
        ToIntFunction<AgentConfig> onReport,
        ToIntFunction<AgentConfig> onHeartbeat
    ) {
        if (onReport.applyAsInt(config) != EXIT_OK) {
            return EXIT_RUNTIME;
        }
        if (onHeartbeat.applyAsInt(config) != EXIT_OK) {
            return EXIT_RUNTIME;
        }
        double nextReport = clock.getAsDouble()
            + config.reportInterval();
        double nextHeartbeat = clock.getAsDouble()
            + config.heartbeatInterval();
        while (!stopEvent.isSet()) {
            double now = clock.getAsDouble();
            double due = Math.min(nextReport, nextHeartbeat);
            if (due > now) {
                if (stopEvent.waitFor(due - now)) {
                    break;
                }
                continue;
            }
            if (nextHeartbeat <= now) {
                if (onHeartbeat.applyAsInt(config) != EXIT_OK) {
                    return EXIT_RUNTIME;
                }
                nextHeartbeat = clock.getAsDouble()
                    + config.heartbeatInterval();
            }
            if (!stopEvent.isSet() && nextReport <= now) {
                if (onReport.applyAsInt(config) != EXIT_OK) {
                    return EXIT_RUNTIME;
                }
                nextReport = clock.getAsDouble()
                    + config.reportInterval();
            }
        }
        return EXIT_OK;
    }

    private void emitReportEvent(
        AgentConfig config,
        Map<String, Object> report,
        Map<String, Object> upload,
        Map<String, Object> incidentResult,
        String token
    ) {
        var counts = report.get("counts") instanceof Map<?, ?> map
            ? map
            : Map.of();
        var selectedCounts = new LinkedHashMap<String, Object>();
        for (var key : REPORT_COUNT_KEYS) {
            selectedCounts.put(key, counts.get(key));
        }
        var incidents = new LinkedHashMap<String, Object>();
        for (var key : List.of("total", "created", "deduplicated")) {
            incidents.put(key, incidentResult.get(key));
        }
        var event = new LinkedHashMap<String, Object>();
        event.put("event", "report");
        event.put("machine_id", config.machineId());
        event.put("ok", Boolean.TRUE.equals(report.get("ok")));
        event.put(
            "inventory_ok",
            Boolean.TRUE.equals(report.get("inventory_ok"))
        );
        event.put("runtime_ok", report.get("runtime_ok"));
        event.put("masked_scan_ok", report.get("secret_ok"));
        event.put("counts", selectedCounts);
        event.put(
            "action_catalog_count",
            listSize(report.get("action_catalog"))
        );
        var runtime = report.get("runtime_bindings");
        event.put(
            "runtime_uncovered_count",
            runtime instanceof Map<?, ?> runtimeMap
                ? listSize(runtimeMap.get("uncovered_references"))
                : 0
        );
        var scan = report.get("secret_scan");
        event.put(
            "masked_findings_count",
            scan instanceof Map<?, ?> scanMap
                ? scanMap.get("findings_count")
                : null
        );
        event.put("snapshot_id", upload.get("snapshot_id"));
        var changes = upload.get("inventory_changes");
        event.put(
            "inventory_changes",
            changes instanceof Map<?, ?> changeMap
                ? changeMap.get("summary")
                : null
        );
        event.put("uploaded", true);
        event.put("incidents", incidents);
        writeSafe(event, token);
    }

    private void emitFailEvent(
        String eventName,
        AgentConfig config,
        String code,
        String message,
        Integer statusCode,
        String token
    ) {
        var tokenValue = token != null && !token.isEmpty()
            ? token
            : environment.getOrDefault(config.tokenEnv(), "");
        var error = new LinkedHashMap<String, Object>();
        error.put("code", code);
        error.put("message", safeMessage(message, tokenValue));
        if (statusCode != null) {
            error.put("status_code", statusCode);
        }
        var event = new LinkedHashMap<String, Object>();
        event.put("event", eventName);
        event.put("machine_id", config.machineId());
        event.put("ok", false);
        event.put("error", error);
        writeSafe(event, tokenValue);
    }

    private String token(AgentConfig config) {
        var token = environment.get(config.tokenEnv());
        if (token == null || token.isEmpty()) {
            throw new AgentConfigException(
                "environment variable " + config.tokenEnv()
                    + " is required"
            );
        }
        return token;
    }

    private static int listSize(Object value) {
        return value instanceof List<?> list ? list.size() : 0;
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

    private static String safeMessage(String message, String token) {
        var text = message == null ? "" : message;
        text = Redactor.redactText(text, 300);
        if (token != null && !token.isEmpty()) {
            text = text.replace(token, "[REDACTED]");
        }
        return text;
    }
}
