package dev.lanshi.aiops.workers.machine;

import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Parses machine agent CLI flags and environment defaults with Python
 * compatible validation.
 */
public final class MachineAgentConfigLoader {

    public record LoadedConfig(AgentConfig config, boolean once) {}

    private MachineAgentConfigLoader() {}

    public static LoadedConfig load(
        String[] arguments,
        Map<String, String> environment
    ) {
        var env = environment == null
            ? Map.<String, String>of()
            : environment;
        boolean once = false;
        var values = new LinkedHashMap<String, String>();
        for (int index = 0; index < arguments.length; index++) {
            var argument = arguments[index];
            if ("--once".equals(argument)) {
                once = true;
                continue;
            }
            String name = argument;
            String value = null;
            int equals = argument.indexOf('=');
            if (equals > 2 && argument.startsWith("--")) {
                name = argument.substring(0, equals);
                value = argument.substring(equals + 1);
            }
            if (
                !List.of(
                    "--machine-id",
                    "--api-url",
                    "--api-token-env",
                    "--manifest",
                    "--policy",
                    "--host-catalog",
                    "--machine-registry",
                    "--report-interval",
                    "--heartbeat-interval",
                    "--request-timeout"
                ).contains(name)
            ) {
                throw new AgentConfigException(
                    "unrecognized arguments: " + argument
                );
            }
            if (value == null) {
                if (index + 1 >= arguments.length) {
                    throw new AgentConfigException(
                        "argument " + name + ": expected one argument"
                    );
                }
                if (arguments[index + 1].startsWith("--")) {
                    throw new AgentConfigException(
                        "argument " + name + ": expected one argument"
                    );
                }
                value = arguments[++index];
            }
            values.put(name, value);
        }
        var machineId = (
            values.containsKey("--machine-id")
                ? values.get("--machine-id")
                : env.get("AIOPS_MACHINE_ID")
        );
        machineId = machineId == null ? "" : machineId.strip();
        if (
            !MachineHeartbeatClient.MACHINE_ID_PATTERN
                .matcher(machineId)
                .matches()
        ) {
            throw new AgentConfigException(
                "machine_id is required and must match ^[a-z0-9][a-z0-9_.-]{0,63}$"
            );
        }
        var apiUrl = (
            values.containsKey("--api-url")
                ? values.get("--api-url")
                : env.get("AIOPS_INCIDENT_API_URL")
        );
        apiUrl = apiUrl == null ? "" : apiUrl.strip();
        while (apiUrl.endsWith("/")) {
            apiUrl = apiUrl.substring(0, apiUrl.length() - 1);
        }
        if (
            apiUrl.isEmpty()
                || !(apiUrl.startsWith("http://")
                    || apiUrl.startsWith("https://"))
                || apiUrl.length() <= apiUrl.indexOf("://") + 3
        ) {
            throw new AgentConfigException(
                "AIOPS_INCIDENT_API_URL or --api-url is required"
            );
        }
        var tokenEnv = values.containsKey("--api-token-env")
            ? values.get("--api-token-env")
            : "AIOPS_API_TOKEN";
        tokenEnv = tokenEnv == null ? "" : tokenEnv.strip();
        if (tokenEnv.isEmpty()) {
            throw new AgentConfigException(
                "--api-token-env must be non-empty"
            );
        }
        var manifestPath = optionalPath(
            values,
            "--manifest",
            env.get("AIOPS_SCRIPT_MANIFEST")
        );
        var policyPath = optionalPath(
            values,
            "--policy",
            env.get("AIOPS_SCRIPT_INVENTORY_POLICY")
        );
        var hostCatalogPath = optionalPath(
            values,
            "--host-catalog",
            env.get("AIOPS_HOST_CATALOG")
        );
        var machineRegistry = optionalPath(
            values,
            "--machine-registry",
            env.get("AIOPS_MACHINE_REGISTRY")
        );
        var reportInterval = positiveInterval(
            values,
            "--report-interval",
            env,
            "AIOPS_AGENT_REPORT_INTERVAL_SECONDS",
            1800.0
        );
        var heartbeatInterval = positiveInterval(
            values,
            "--heartbeat-interval",
            env,
            "AIOPS_AGENT_HEARTBEAT_INTERVAL_SECONDS",
            120.0
        );
        var requestTimeout = positiveInterval(
            values,
            "--request-timeout",
            env,
            "AIOPS_AGENT_REQUEST_TIMEOUT_SECONDS",
            15.0
        );
        var token = env.get(tokenEnv);
        if (token == null || token.isEmpty()) {
            throw new AgentConfigException(
                "environment variable " + tokenEnv + " is required"
            );
        }
        if (envBool(env, "AIOPS_AGENT_ONCE", false)) {
            once = true;
        }
        return new LoadedConfig(
            new AgentConfig(
                machineId,
                apiUrl,
                tokenEnv,
                manifestPath,
                policyPath,
                machineRegistry,
                reportInterval,
                heartbeatInterval,
                requestTimeout,
                hostCatalogPath
            ),
            once
        );
    }

    private static Path optionalPath(
        Map<String, String> values,
        String flag,
        String environmentValue
    ) {
        var raw = values.containsKey(flag)
            ? values.get(flag)
            : environmentValue;
        if (raw == null) {
            return null;
        }
        var text = raw.strip();
        if (text.isEmpty()) {
            return null;
        }
        try {
            return Path.of(text);
        } catch (InvalidPathException exception) {
            throw new AgentConfigException(
                "agent path options must be strings"
            );
        }
    }

    private static double positiveInterval(
        Map<String, String> values,
        String flag,
        Map<String, String> env,
        String environmentName,
        double fallback
    ) {
        var raw = values.containsKey(flag)
            ? values.get(flag)
            : env.get(environmentName);
        if (raw == null) {
            return fallback;
        }
        double value;
        try {
            value = Double.parseDouble(raw.strip());
        } catch (NumberFormatException exception) {
            throw new AgentConfigException(
                environmentName + " must be a positive number"
            );
        }
        if (!Double.isFinite(value) || value <= 0) {
            throw new AgentConfigException(
                environmentName + " must be a positive number"
            );
        }
        return value;
    }

    private static boolean envBool(
        Map<String, String> env,
        String name,
        boolean defaultValue
    ) {
        var raw = env.get(name);
        if (raw == null || raw.isEmpty()) {
            return defaultValue;
        }
        return switch (raw.strip().toLowerCase(Locale.ROOT)) {
            case "1", "true", "yes", "on" -> true;
            case "0", "false", "no", "off" -> false;
            default -> throw new AgentConfigException(
                name + " must be a boolean-like value"
            );
        };
    }
}
