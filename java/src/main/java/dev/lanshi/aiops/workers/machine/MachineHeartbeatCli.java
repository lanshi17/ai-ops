package dev.lanshi.aiops.workers.machine;

import dev.lanshi.aiops.infrastructure.integrations.approvals.NotificationTemplates;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import dev.lanshi.aiops.infrastructure.security.Redactor;
import java.io.PrintStream;
import java.util.LinkedHashMap;
import java.util.Map;
import tools.jackson.databind.json.JsonMapper;

/**
 * CLI entrypoint for sending one machine heartbeat to the Incident API.
 */
public final class MachineHeartbeatCli {

    public static final int EXIT_OK = 0;
    public static final int EXIT_API_ERROR = 1;
    public static final int EXIT_USAGE = 2;
    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );

    private MachineHeartbeatCli() {}

    public static void main(String[] args) {
        System.exit(
            run(
                args,
                System.getenv(),
                System.out,
                System.err,
                new MachineHeartbeatClient()
            )
        );
    }

    public static int run(
        String[] args,
        Map<String, String> environment,
        PrintStream output,
        PrintStream error,
        HeartbeatSender sender
    ) {
        var env = environment == null ? Map.<String, String>of() : environment;
        String machineId = nonEmptyOrNull(env.get("AIOPS_MACHINE_ID"));
        var apiUrl = nonEmpty(
            env.get("AIOPS_INCIDENT_API_URL"),
            "http://127.0.0.1:8080"
        );
        var tokenEnv = "AIOPS_API_TOKEN";
        double timeout = 15.0;
        for (int index = 0; index < args.length; index++) {
            var argument = args[index];
            if (argument.startsWith("--request-timeout=")) {
                var value = argument.substring(
                    "--request-timeout=".length()
                );
                try {
                    timeout = Double.parseDouble(value);
                } catch (NumberFormatException exception) {
                    return fail(
                        output,
                        "--request-timeout must be positive",
                        ""
                    );
                }
                continue;
            }
            if (
                argument.equals("--machine-id")
                    || argument.equals("--api-url")
                    || argument.equals("--api-token-env")
                    || argument.equals("--request-timeout")
            ) {
                if (index + 1 >= args.length) {
                    return fail(
                        output,
                        "argument " + argument
                            + ": expected one argument",
                        ""
                    );
                }
                var value = args[++index];
                if (argument.equals("--machine-id")) {
                    machineId = nonEmptyOrNull(value);
                } else if (argument.equals("--api-url")) {
                    apiUrl = value;
                } else if (argument.equals("--api-token-env")) {
                    tokenEnv = value;
                } else {
                    try {
                        timeout = Double.parseDouble(value);
                    } catch (NumberFormatException exception) {
                        return fail(
                            output,
                            "--request-timeout must be positive",
                            ""
                        );
                    }
                }
                continue;
            }
            if (argument.startsWith("--machine-id=")) {
                machineId = nonEmptyOrNull(
                    argument.substring("--machine-id=".length())
                );
            } else if (argument.startsWith("--api-url=")) {
                apiUrl = argument.substring("--api-url=".length());
            } else if (argument.startsWith("--api-token-env=")) {
                tokenEnv = argument.substring(
                    "--api-token-env=".length()
                );
            } else {
                return fail(
                    output,
                    "unrecognized arguments: " + argument,
                    ""
                );
            }
        }
        if (machineId == null || machineId.isEmpty()) {
            return fail(
                output,
                "--machine-id or AIOPS_MACHINE_ID is required",
                ""
            );
        }
        if (
            !MachineHeartbeatClient.MACHINE_ID_PATTERN
                .matcher(machineId)
                .matches()
        ) {
            return fail(
                output,
                "machine_id must match ^[a-z0-9][a-z0-9_.-]{0,63}$",
                ""
            );
        }
        if (!Double.isFinite(timeout) || timeout <= 0) {
            return fail(
                output,
                "--request-timeout must be positive",
                ""
            );
        }
        var token = env.get(tokenEnv);
        if (token == null || token.isEmpty()) {
            return fail(
                output,
                "environment variable " + tokenEnv + " is required",
                ""
            );
        }
        try {
            var body = sender.send(machineId, apiUrl, token, timeout);
            var payload = new LinkedHashMap<String, Object>();
            payload.put("ok", true);
            payload.put(
                "machine_id",
                NotificationTemplates.isTruthy(body.get("machine_id"))
                    ? String.valueOf(body.get("machine_id"))
                    : machineId
            );
            payload.put("status", body.get("status"));
            payload.put("last_seen_at", body.get("last_seen_at"));
            payload.put(
                "heartbeat",
                !body.containsKey("heartbeat")
                    || NotificationTemplates.isTruthy(
                        body.get("heartbeat")
                    )
            );
            writeSafe(output, payload, token);
            return EXIT_OK;
        } catch (MachineUploadException exception) {
            var payload = new LinkedHashMap<String, Object>();
            payload.put("ok", false);
            payload.put("machine_id", machineId);
            payload.put("heartbeat", false);
            var errorBody = new LinkedHashMap<String, Object>();
            errorBody.put("code", exception.code());
            errorBody.put(
                "message",
                safeMessage(exception.message(), token)
            );
            errorBody.put("status_code", exception.statusCode());
            payload.put("error", errorBody);
            writeSafe(output, payload, token);
            return EXIT_API_ERROR;
        } catch (MachineReportException exception) {
            return fail(
                output,
                safeMessage(exception.getMessage(), token),
                ""
            );
        }
    }

    private static int fail(
        PrintStream output,
        String message,
        String token
    ) {
        var payload = new LinkedHashMap<String, Object>();
        payload.put("ok", false);
        payload.put("error", message);
        writeSafe(output, payload, token);
        return EXIT_USAGE;
    }

    private static void writeSafe(
        PrintStream output,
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

    private static String nonEmpty(String value, String fallback) {
        return value == null || value.isEmpty() ? fallback : value;
    }

    private static String nonEmptyOrNull(String value) {
        return value == null || value.isEmpty() ? null : value;
    }
}
