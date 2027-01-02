package dev.lanshi.aiops.workers.machine;

import dev.lanshi.aiops.infrastructure.execution.manifest.ScriptPathExpander;
import dev.lanshi.aiops.infrastructure.integrations.approvals.NotificationTemplates;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import dev.lanshi.aiops.infrastructure.security.Redactor;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import tools.jackson.databind.json.JsonMapper;

/**
 * Standalone CLI for building, optionally uploading and emitting machine
 * script management reports.
 */
public final class MachineReportCli {

    public static final int EXIT_OK = 0;
    public static final int EXIT_ISSUES = 1;
    public static final int EXIT_USAGE = 2;
    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );

    private record Options(
        String machineId,
        Path machineRegistry,
        Path manifest,
        Path policy,
        Path hostCatalog,
        List<Path> roots,
        int maxDepth,
        boolean noRuntimeAudit,
        boolean secretScan,
        List<Path> unitDirs,
        List<Path> cronDirs,
        Path output,
        boolean upload,
        boolean emitIncidents,
        String apiUrl,
        String apiTokenEnv,
        double requestTimeout
    ) {}

    private MachineReportCli() {}

    public static void main(String[] args) {
        System.exit(
            run(
                args,
                System.getenv(),
                System.out,
                System.err
            )
        );
    }

    public static int run(
        String[] args,
        Map<String, String> environment,
        PrintStream output,
        PrintStream error
    ) {
        var builder = new MachineReportBuilder();
        var uploader = new MachineReportUploader();
        return run(
            args,
            environment,
            output,
            error,
            builder::build,
            uploader::uploadReport,
            uploader::emitIncidents
        );
    }

    public static int run(
        String[] args,
        Map<String, String> environment,
        PrintStream output,
        PrintStream error,
        Function<MachineReportRequest, Map<String, Object>> reportBuilder,
        MachineAgent.ReportUploader uploader,
        MachineAgent.IncidentEmitter emitter
    ) {
        var env = environment == null
            ? Map.<String, String>of()
            : environment;
        Options options;
        try {
            options = parseOptions(args, env);
        } catch (IllegalArgumentException exception) {
            return fail(output, exception.getMessage(), "");
        }
        if (options.machineId() == null || options.machineId().isEmpty()) {
            return fail(
                output,
                "--machine-id or AIOPS_MACHINE_ID is required",
                ""
            );
        }
        if (
            !MachineHeartbeatClient.MACHINE_ID_PATTERN
                .matcher(options.machineId())
                .matches()
        ) {
            return fail(
                output,
                "machine_id must match ^[a-z0-9][a-z0-9_.-]{0,63}$",
                ""
            );
        }
        if (options.maxDepth() < 0) {
            return fail(output, "--max-depth must be >= 0", "");
        }
        if (
            !Double.isFinite(options.requestTimeout())
                || options.requestTimeout() <= 0
        ) {
            return fail(
                output,
                "--request-timeout must be positive",
                ""
            );
        }
        var roots = new ArrayList<Path>(options.roots());
        if (roots.isEmpty()) {
            for (var part : env.getOrDefault(
                "AIOPS_SCRIPT_ROOTS",
                ""
            ).split(",")) {
                var cleaned = part.strip();
                if (!cleaned.isEmpty()) {
                    roots.add(Path.of(cleaned));
                }
            }
        }
        var token = env.get(options.apiTokenEnv());
        if (
            options.upload()
                && (token == null || token.isEmpty())
        ) {
            return fail(
                output,
                "environment variable " + options.apiTokenEnv()
                    + " is required with --upload",
                ""
            );
        }
        if (options.emitIncidents() && !options.upload()) {
            return fail(
                output,
                "--emit-incidents requires --upload",
                ""
            );
        }
        Map<String, Object> report;
        try {
            var hostCatalog = options.hostCatalog();
            report = reportBuilder.apply(
                new MachineReportRequest(
                    options.machineId(),
                    roots,
                    hostCatalog == null ? options.manifest() : null,
                    hostCatalog == null ? options.policy() : null,
                    hostCatalog,
                    options.machineRegistry(),
                    options.maxDepth(),
                    !options.noRuntimeAudit(),
                    options.unitDirs().isEmpty()
                        ? null
                        : options.unitDirs(),
                    options.cronDirs().isEmpty()
                        ? null
                        : options.cronDirs(),
                    options.secretScan()
                )
            );
        } catch (RuntimeException exception) {
            return fail(output, exception.getMessage(), "");
        }
        var rendered = CODEC.write(report) + "\n";
        if (options.output() != null) {
            try {
                var path = ScriptPathExpander.expandUserPath(
                    options.output()
                );
                var parent = path.getParent();
                if (parent != null) {
                    Files.createDirectories(parent);
                }
                Files.writeString(
                    path,
                    rendered,
                    StandardCharsets.UTF_8
                );
            } catch (IOException | RuntimeException exception) {
                return fail(output, exception.getMessage(), "");
            }
        }
        var reportOk = Boolean.TRUE.equals(report.get("ok"));
        if (!options.upload()) {
            writeSafe(output, rendered, token);
            return reportOk ? EXIT_OK : EXIT_ISSUES;
        }
        var uploadToken = token == null ? "" : token;
        Map<String, Object> upload;
        try {
            upload = uploader.upload(
                report,
                options.apiUrl(),
                uploadToken,
                options.requestTimeout()
            );
        } catch (MachineUploadException exception) {
            var payload = new LinkedHashMap<String, Object>();
            payload.put("ok", false);
            payload.put("machine_id", options.machineId());
            payload.put("report_ok", reportOk);
            payload.put("uploaded", false);
            payload.put(
                "error",
                errorBody(
                    exception.code(),
                    exception.message(),
                    exception.statusCode()
                )
            );
            writeSafe(output, CODEC.write(payload), uploadToken);
            return EXIT_ISSUES;
        } catch (MachineReportException exception) {
            return fail(
                output,
                exception.getMessage(),
                uploadToken
            );
        }
        Map<String, Object> incidentResult = null;
        if (options.emitIncidents()) {
            try {
                var incidentPayloads =
                    MachineReportAuditIncidents.build(report);
                incidentResult = emitter.emit(
                    incidentPayloads,
                    options.apiUrl(),
                    uploadToken,
                    options.requestTimeout()
                );
            } catch (MachineUploadException exception) {
                var payload = new LinkedHashMap<String, Object>();
                payload.put("ok", false);
                payload.put("machine_id", options.machineId());
                payload.put("report_ok", reportOk);
                payload.put("uploaded", true);
                payload.put("incidents_uploaded", false);
                payload.put(
                    "error",
                    errorBody(
                        exception.code(),
                        exception.message(),
                        exception.statusCode()
                    )
                );
                writeSafe(output, CODEC.write(payload), uploadToken);
                return EXIT_ISSUES;
            } catch (MachineReportException exception) {
                return fail(
                    output,
                    exception.getMessage(),
                    uploadToken
                );
            }
        }
        var uploadSelected = new LinkedHashMap<String, Object>();
        for (var key : List.of(
            "inventory_summary",
            "latest_inventory",
            "snapshot_id",
            "inventory_changes"
        )) {
            uploadSelected.put(key, upload.get(key));
        }
        var payload = new LinkedHashMap<String, Object>();
        payload.put("ok", reportOk);
        payload.put("machine_id", options.machineId());
        payload.put("report_ok", reportOk);
        payload.put(
            "inventory_ok",
            Boolean.TRUE.equals(report.get("inventory_ok"))
        );
        payload.put("runtime_ok", report.get("runtime_ok"));
        payload.put("secret_ok", report.get("secret_ok"));
        payload.put("uploaded", true);
        payload.put("upload", uploadSelected);
        payload.put("report", report);
        if (incidentResult != null) {
            payload.put("incidents", incidentResult);
        }
        writeSafe(output, CODEC.write(payload), uploadToken);
        return reportOk ? EXIT_OK : EXIT_ISSUES;
    }

    private static Options parseOptions(
        String[] args,
        Map<String, String> env
    ) {
        String machineId = nonEmptyOrNull(env.get("AIOPS_MACHINE_ID"));
        Path machineRegistry = optionalPath(env.get("AIOPS_MACHINE_REGISTRY"));
        Path manifest = optionalPath(env.get("AIOPS_SCRIPT_MANIFEST"));
        Path policy = optionalPath(
            env.get("AIOPS_SCRIPT_INVENTORY_POLICY")
        );
        Path hostCatalog = optionalPath(env.get("AIOPS_HOST_CATALOG"));
        var roots = new ArrayList<Path>();
        int maxDepth = 3;
        boolean noRuntimeAudit = false;
        boolean secretScan = false;
        var unitDirs = new ArrayList<Path>();
        var cronDirs = new ArrayList<Path>();
        Path output = null;
        boolean upload = false;
        boolean emitIncidents = false;
        var apiUrl = NotificationTemplates.isTruthy(
            env.get("AIOPS_INCIDENT_API_URL")
        )
            ? env.get("AIOPS_INCIDENT_API_URL")
            : "http://127.0.0.1:8080";
        var apiTokenEnv = "AIOPS_API_TOKEN";
        double requestTimeout = 15.0;
        for (int index = 0; index < args.length; index++) {
            var argument = args[index];
            if ("--no-runtime-audit".equals(argument)) {
                noRuntimeAudit = true;
                continue;
            }
            if ("--secret-scan".equals(argument)) {
                secretScan = true;
                continue;
            }
            if ("--upload".equals(argument)) {
                upload = true;
                continue;
            }
            if ("--emit-incidents".equals(argument)) {
                emitIncidents = true;
                continue;
            }
            var parsed = option(argument);
            if (parsed == null) {
                throw new IllegalArgumentException(
                    "unrecognized arguments: " + argument
                );
            }
            String value;
            if (parsed.value() != null) {
                value = parsed.value();
            } else {
                if (index + 1 >= args.length) {
                    throw new IllegalArgumentException(
                        "argument " + parsed.name()
                            + ": expected one argument"
                    );
                }
                if (args[index + 1].startsWith("--")) {
                    throw new IllegalArgumentException(
                        "argument " + parsed.name()
                            + ": expected one argument"
                    );
                }
                value = args[++index];
            }
            switch (parsed.name()) {
                case "--machine-id" -> machineId = nonEmptyOrNull(
                    value.strip()
                );
                case "--machine-registry" -> machineRegistry =
                    optionalPath(value);
                case "--manifest" -> manifest = optionalPath(value);
                case "--policy" -> policy = optionalPath(value);
                case "--host-catalog" -> hostCatalog = optionalPath(value);
                case "--root" -> roots.add(Path.of(value));
                case "--max-depth" -> {
                    try {
                        maxDepth = Integer.parseInt(value.strip());
                    } catch (NumberFormatException exception) {
                        throw new IllegalArgumentException(
                            "argument --max-depth: invalid int value: "
                                + value
                        );
                    }
                }
                case "--unit-dir" -> unitDirs.add(Path.of(value));
                case "--cron-dir" -> cronDirs.add(Path.of(value));
                case "--output" -> output = Path.of(value);
                case "--api-url" -> apiUrl = value;
                case "--api-token-env" -> apiTokenEnv = value;
                case "--request-timeout" -> {
                    try {
                        requestTimeout = Double.parseDouble(
                            value.strip()
                        );
                    } catch (NumberFormatException exception) {
                        throw new IllegalArgumentException(
                            "argument --request-timeout: invalid float value: "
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
            machineId,
            machineRegistry,
            manifest,
            policy,
            hostCatalog,
            roots,
            maxDepth,
            noRuntimeAudit,
            secretScan,
            unitDirs,
            cronDirs,
            output,
            upload,
            emitIncidents,
            apiUrl,
            apiTokenEnv,
            requestTimeout
        );
    }

    private record OptionValue(String name, String value) {}

    private static OptionValue option(String argument) {
        for (var name : List.of(
            "--machine-id",
            "--machine-registry",
            "--manifest",
            "--policy",
            "--host-catalog",
            "--root",
            "--max-depth",
            "--unit-dir",
            "--cron-dir",
            "--output",
            "--api-url",
            "--api-token-env",
            "--request-timeout"
        )) {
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

    private static Map<String, Object> errorBody(
        String code,
        String message,
        Integer statusCode
    ) {
        var body = new LinkedHashMap<String, Object>();
        body.put("code", code);
        body.put("message", Redactor.redactText(message, 300));
        body.put("status_code", statusCode);
        return body;
    }

    private static int fail(
        PrintStream output,
        String message,
        String token
    ) {
        var payload = new LinkedHashMap<String, Object>();
        payload.put("ok", false);
        payload.put("error", message);
        writeSafe(output, CODEC.write(payload), token);
        return EXIT_USAGE;
    }

    private static void writeSafe(
        PrintStream output,
        String rendered,
        String token
    ) {
        var text = rendered;
        if (token != null && !token.isEmpty()) {
            text = text.replace(token, "[REDACTED]");
        }
        output.println(text);
        output.flush();
    }

    private static Path optionalPath(String value) {
        if (value == null) {
            return null;
        }
        var text = value.strip();
        return text.isEmpty() ? null : Path.of(text);
    }

    private static String nonEmptyOrNull(String value) {
        return value == null || value.isEmpty() ? null : value;
    }
}
