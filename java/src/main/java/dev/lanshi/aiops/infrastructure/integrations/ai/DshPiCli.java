package dev.lanshi.aiops.infrastructure.integrations.ai;

import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.execution.action_wrapper.ActionCatalogLoader;
import dev.lanshi.aiops.infrastructure.execution.registry.ActionRegistry;
import dev.lanshi.aiops.infrastructure.integrations.approvals.NotificationError;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import tools.jackson.databind.json.JsonMapper;

/**
 * Local dsh-pi diagnosis CLI orchestration: input/incident loading, local
 * policy review, optional Incident API transition/writeback and notification.
 */
public final class DshPiCli {

    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );
    private static final double INCIDENT_API_TIMEOUT_SECONDS = 20.0;

    private record Options(
        String inputPath,
        String incidentId,
        String apiUrl,
        String apiToken,
        boolean noWrite,
        boolean advance,
        boolean sendNotification,
        String binary,
        Double timeout
    ) {}

    private DshPiCli() {}

    public static void main(String[] args) {
        System.exit(
            run(
                args,
                System.in,
                System.out,
                System.err,
                Settings.fromEnvironment()
            )
        );
    }

    public static int run(
        String[] args,
        InputStream input,
        PrintStream output,
        PrintStream error,
        Settings settings
    ) {
        return run(
            args,
            input,
            output,
            error,
            settings,
            null,
            null,
            null,
            null
        );
    }

    public static int run(
        String[] args,
        InputStream input,
        PrintStream output,
        PrintStream error,
        Settings settings,
        ActionRegistry registry,
        AiDiagnosisClient diagnosisClient,
        OpenClawTransport apiTransport,
        DshPiNotifier notifier
    ) {
        Options options;
        try {
            options = parseOptions(args);
        } catch (IllegalArgumentException exception) {
            error.println(exception.getMessage());
            return 2;
        }
        var effectiveSettings = settings == null
            ? Settings.fromEnvironment()
            : settings;
        var effectiveRegistry = registry == null
            ? buildRegistry(effectiveSettings)
            : registry;
        var environment = System.getenv();
        var apiUrl = firstNonEmpty(
            options.apiUrl(),
            environment.get("AIOPS_API_URL"),
            environment.get("AIOPS_INCIDENT_API_URL"),
            ""
        ).strip();
        var apiToken = firstNonEmpty(
            options.apiToken(),
            environment.get("AIOPS_API_TOKEN"),
            ""
        ).strip();
        var api = new IncidentApiClient(
            apiUrl,
            apiToken,
            INCIDENT_API_TIMEOUT_SECONDS,
            apiTransport == null
                ? new JdkHttpClientTransport()
                : apiTransport
        );
        Map<String, Object> context;
        Map<String, Object> incident;
        if (
            options.incidentId() != null
                && !options.incidentId().isEmpty()
        ) {
            if (apiUrl.isEmpty() || apiToken.isEmpty()) {
                writeError(
                    error,
                    "CONFIG_ERROR",
                    "--incident requires --api-url and --api-token"
                );
                return 2;
            }
            try {
                incident = api.fetchIncident(options.incidentId());
            } catch (OpenClawError exception) {
                writeError(error, exception.code(), exception.message());
                return 6;
            }
            context = DshPiContext.buildIncidentContext(incident);
        } else {
            String raw;
            try {
                if (options.inputPath() != null) {
                    raw = Files.readString(
                        Path.of(options.inputPath()),
                        StandardCharsets.UTF_8
                    );
                } else {
                    raw = new String(
                        input.readAllBytes(),
                        StandardCharsets.UTF_8
                    );
                }
            } catch (IOException | RuntimeException exception) {
                writeError(
                    error,
                    "CONFIG_ERROR",
                    "AI context is not valid JSON"
                );
                return 2;
            }
            Object parsed;
            try {
                parsed = CODEC.parse(raw);
            } catch (RuntimeException exception) {
                writeError(
                    error,
                    "CONFIG_ERROR",
                    "AI context is not valid JSON"
                );
                return 2;
            }
            if (!(parsed instanceof Map<?, ?> parsedMap)) {
                writeError(
                    error,
                    "CONFIG_ERROR",
                    "AI context must be an object"
                );
                return 2;
            }
            context = toStringMap(parsedMap);
            incident = new LinkedHashMap<String, Object>();
            incident.put("incident_id", context.get("incident_id"));
            incident.put("source", context.get("source"));
            incident.put("service", context.get("service"));
            incident.put("target", context.get("target"));
            incident.put("severity", context.get("severity"));
            incident.put("alert", context.get("alert"));
        }
        var client = diagnosisClient == null
            ? defaultClient(options, effectiveSettings, effectiveRegistry)
            : diagnosisClient;
        var adapter = new OpenClawAdapter(
            client,
            new AiPolicyService(effectiveRegistry),
            effectiveSettings
        );
        AiDiagnosisResult result;
        try {
            result = adapter.evaluate(context);
        } catch (ApiError exception) {
            writeError(
                error,
                exception.code().name(),
                exception.getMessage()
            );
            return 4;
        } catch (OpenClawError exception) {
            writeError(error, exception.code(), exception.message());
            return "AI_TIMEOUT".equals(exception.code()) ? 5 : 6;
        }
        var diagnosis = result.output();
        var incidentId = String.valueOf(diagnosis.get("incident_id"));
        var response = new LinkedHashMap<String, Object>();
        response.put("diagnosis", diagnosis);
        response.put("policy", result.policy().metadata());
        response.put("written", false);
        Map<String, Object> approval = null;
        var shouldWrite = !apiUrl.isEmpty()
            && !apiToken.isEmpty()
            && !options.noWrite();
        if (shouldWrite) {
            try {
                if (options.advance()) {
                    var current = api.fetchIncident(incidentId);
                    var status = current.get("status");
                    if ("RECEIVED".equals(status)) {
                        api.transitionIncident(incidentId, "REMEDIATING");
                        status = "REMEDIATING";
                    }
                    if (
                        "REMEDIATING".equals(status)
                            || "VERIFYING".equals(status)
                    ) {
                        api.transitionIncident(incidentId, "AI_ANALYZING");
                    } else if (!"AI_ANALYZING".equals(status)) {
                        throw new OpenClawError(
                            "AI_UPSTREAM_ERROR",
                            "Incident status " + status
                                + " cannot transition to AI_ANALYZING"
                        );
                    }
                }
                var written = api.writeDiagnosis(incidentId, diagnosis);
                if (written.get("approval") instanceof Map<?, ?> map) {
                    approval = toStringMap(map);
                }
                response.put("written", true);
                var write = new LinkedHashMap<String, Object>();
                write.put("incident_id", incidentId);
                write.put("next_status", written.get("next_status"));
                write.put(
                    "approval_id",
                    approval == null ? null : approval.get("approval_id")
                );
                response.put("write", write);
            } catch (OpenClawError exception) {
                writeError(error, exception.code(), exception.message());
                return 6;
            }
        }
        if (options.sendNotification()) {
            var effectiveNotifier = notifier == null
                ? new NotificationHubDshPiNotifier(effectiveSettings)
                : notifier;
            try {
                var notification = effectiveNotifier.send(
                    incident,
                    diagnosis,
                    approval
                );
                response.put(
                    "notification",
                    notificationSummary(notification)
                );
            } catch (NotificationError exception) {
                writeError(error, exception.code(), exception.message());
                return 7;
            }
        }
        output.println(CODEC.write(response));
        output.flush();
        return 0;
    }

    private static DshPiClient defaultClient(
        Options options,
        Settings settings,
        ActionRegistry registry
    ) {
        var binary = firstNonEmpty(
            options.binary(),
            settings.dshPiBin()
        );
        var timeout = options.timeout() != null && options.timeout() != 0.0
            ? options.timeout()
            : settings.dshPiTimeoutSeconds();
        return new DshPiClient(
            binary,
            settings.dshPiHome(),
            timeout,
            settings.dshPiMaxOutputBytes(),
            registry.names(),
            registry.describe(),
            null,
            null,
            null
        );
    }

    private static ActionRegistry buildRegistry(Settings settings) {
        var registry = new ActionRegistry();
        for (var definition : ActionCatalogLoader.load(settings).values()) {
            registry.register(definition);
        }
        return registry;
    }

    private static Options parseOptions(String[] args) {
        String inputPath = null;
        String incidentId = null;
        String apiUrl = null;
        String apiToken = null;
        boolean noWrite = false;
        boolean advance = false;
        boolean notify = false;
        String binary = null;
        Double timeout = null;
        for (int index = 0; index < args.length; index++) {
            var argument = args[index];
            if ("--no-write".equals(argument)) {
                noWrite = true;
                continue;
            }
            if ("--advance".equals(argument)) {
                advance = true;
                continue;
            }
            if ("--notify".equals(argument)) {
                notify = true;
                continue;
            }
            var option = optionValue(argument);
            if (option == null) {
                throw new IllegalArgumentException(
                    "unrecognized arguments: " + argument
                );
            }
            String value;
            if (option.value() != null) {
                value = option.value();
            } else {
                if (index + 1 >= args.length) {
                    throw new IllegalArgumentException(
                        "argument " + option.name()
                            + ": expected one argument"
                    );
                }
                value = args[++index];
            }
            switch (option.name()) {
                case "--input" -> inputPath = value;
                case "--incident" -> incidentId = value;
                case "--api-url" -> apiUrl = value;
                case "--api-token" -> apiToken = value;
                case "--binary" -> binary = value;
                case "--timeout" -> {
                    try {
                        timeout = Double.parseDouble(value);
                    } catch (NumberFormatException exception) {
                        throw new IllegalArgumentException(
                            "argument --timeout: invalid float value: "
                                + value
                        );
                    }
                }
                default -> throw new IllegalArgumentException(
                    "unrecognized arguments: " + argument
                );
            }
        }
        return new Options(
            inputPath,
            incidentId,
            apiUrl,
            apiToken,
            noWrite,
            advance,
            notify,
            binary,
            timeout
        );
    }

    private record OptionValue(String name, String value) {}

    private static OptionValue optionValue(String argument) {
        for (var name : new String[] {
            "--input",
            "--incident",
            "--api-url",
            "--api-token",
            "--binary",
            "--timeout"
        }) {
            if (name.equals(argument)) {
                return new OptionValue(name, null);
            }
            if (argument.startsWith(name + "=")) {
                return new OptionValue(
                    name,
                    argument.substring(name.length() + 1)
                );
            }
        }
        return null;
    }

    private static Map<String, Object> notificationSummary(
        Map<String, Object> notification
    ) {
        var summary = new LinkedHashMap<String, Object>();
        for (var key : new String[] {
            "accepted",
            "delivered",
            "request_id",
            "channel",
            "summary",
            "error"
        }) {
            summary.put(
                key,
                notification == null ? null : notification.get(key)
            );
        }
        return summary;
    }

    private static Map<String, Object> toStringMap(Map<?, ?> map) {
        var result = new LinkedHashMap<String, Object>();
        map.forEach((key, value) -> result.put(String.valueOf(key), value));
        return result;
    }

    private static String firstNonEmpty(String... values) {
        for (var value : values) {
            if (value != null && !value.isEmpty()) {
                return value;
            }
        }
        return "";
    }

    private static void writeError(
        PrintStream error,
        String code,
        String message
    ) {
        var body = new LinkedHashMap<String, Object>();
        var detail = new LinkedHashMap<String, Object>();
        detail.put("code", code);
        detail.put("message", message);
        body.put("error", detail);
        error.println(CODEC.write(body));
        error.flush();
    }
}
