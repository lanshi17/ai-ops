package dev.lanshi.aiops.workers.monitoring;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Parses monitoring collector CLI flags and environment defaults.
 */
public final class MonitorConfigLoader {

    public record Loaded(MonitorConfig config, boolean once) {}

    private MonitorConfigLoader() {}

    public static Loaded load(
        String[] arguments,
        Map<String, String> environment
    ) {
        var env = environment == null
            ? Map.<String, String>of()
            : environment;
        var values = new LinkedHashMap<String, String>();
        var machineIdsRaw = new ArrayList<String>();
        boolean once = false;
        boolean resourcesOnly = false;
        boolean attacksOnly = false;
        for (int index = 0; index < arguments.length; index++) {
            var argument = arguments[index];
            if ("--once".equals(argument)) {
                once = true;
                continue;
            }
            if ("--resources-only".equals(argument)) {
                resourcesOnly = true;
                continue;
            }
            if ("--attacks-only".equals(argument)) {
                attacksOnly = true;
                continue;
            }
            String name = argument;
            String value = null;
            int equals = argument.indexOf('=');
            if (equals > 2 && argument.startsWith("--")) {
                name = argument.substring(0, equals);
                value = argument.substring(equals + 1);
            }
            if ("--registry".equals(name)) {
                name = "--machine-registry";
            }
            if ("--machine-id".equals(name)) {
                if (value == null) {
                    if (index + 1 >= arguments.length || arguments[index + 1].startsWith("--")) {
                        throw new MonitorConfigException(
                            "argument --machine-id: expected one argument"
                        );
                    }
                    value = arguments[++index];
                }
                machineIdsRaw.add(value);
                continue;
            }
            if (
                !List.of(
                    "--machine-registry",
                    "--api-url",
                    "--api-token-env",
                    "--interval",
                    "--attack-interval",
                    "--timeout",
                    "--window-days"
                ).contains(name)
            ) {
                throw new MonitorConfigException(
                    "unrecognized arguments: " + argument
                );
            }
            if (value == null) {
                if (index + 1 >= arguments.length || arguments[index + 1].startsWith("--")) {
                    throw new MonitorConfigException(
                        "argument " + name + ": expected one argument"
                    );
                }
                value = arguments[++index];
            }
            values.put(name, value);
        }
        var registry = firstNonEmpty(
            values.get("--machine-registry"),
            env.get("AIOPS_MACHINE_REGISTRY"),
            ""
        ).strip();
        if (registry.isEmpty()) {
            throw new MonitorConfigException(
                "AIOPS_MACHINE_REGISTRY or --machine-registry is required"
            );
        }
        var apiUrl = firstNonEmpty(
            values.get("--api-url"),
            env.get("AIOPS_INCIDENT_API_URL"),
            ""
        ).strip();
        while (apiUrl.endsWith("/")) {
            apiUrl = apiUrl.substring(0, apiUrl.length() - 1);
        }
        if (
            apiUrl.isEmpty()
                || !(apiUrl.startsWith("http://")
                    || apiUrl.startsWith("https://"))
                || apiUrl.length() <= apiUrl.indexOf("://") + 3
        ) {
            throw new MonitorConfigException(
                "AIOPS_INCIDENT_API_URL or --api-url is required"
            );
        }
        var tokenEnv = values.containsKey("--api-token-env")
            ? values.get("--api-token-env")
            : "AIOPS_API_TOKEN";
        tokenEnv = tokenEnv == null ? "" : tokenEnv.strip();
        if (tokenEnv.isEmpty()) {
            throw new MonitorConfigException(
                "environment variable  is required"
            );
        }
        if (env.get(tokenEnv) == null || env.get(tokenEnv).isEmpty()) {
            throw new MonitorConfigException(
                "environment variable " + tokenEnv + " is required"
            );
        }
        var interval = positive(
            values.containsKey("--interval")
                ? values.get("--interval")
                : env.get("AIOPS_MONITOR_INTERVAL_SECONDS"),
            60.0,
            "AIOPS_MONITOR_INTERVAL_SECONDS"
        );
        var attackInterval = positive(
            values.containsKey("--attack-interval")
                ? values.get("--attack-interval")
                : env.get("AIOPS_MONITOR_ATTACK_INTERVAL_SECONDS"),
            300.0,
            "AIOPS_MONITOR_ATTACK_INTERVAL_SECONDS"
        );
        var timeout = positive(
            values.containsKey("--timeout")
                ? values.get("--timeout")
                : env.get("AIOPS_MONITOR_SSH_TIMEOUT_SECONDS"),
            15.0,
            "AIOPS_MONITOR_SSH_TIMEOUT_SECONDS"
        );
        int windowDays;
        if (values.containsKey("--window-days")) {
            try {
                windowDays = Integer.parseInt(
                    values.get("--window-days").strip()
                );
            } catch (NumberFormatException exception) {
                throw new MonitorConfigException(
                    "AIOPS_MONITOR_ATTACK_WINDOW_DAYS must be an integer"
                );
            }
        } else {
            var raw = env.getOrDefault(
                "AIOPS_MONITOR_ATTACK_WINDOW_DAYS",
                "7"
            );
            try {
                windowDays = Integer.parseInt(raw.strip());
            } catch (NumberFormatException exception) {
                throw new MonitorConfigException(
                    "AIOPS_MONITOR_ATTACK_WINDOW_DAYS must be an integer"
                );
            }
        }
        if (windowDays < 1 || windowDays > 14) {
            throw new MonitorConfigException(
                "window_days must be between 1 and 14"
            );
        }
        var machineIds = new ArrayList<String>();
        for (var raw : machineIdsRaw) {
            for (var part : raw.split(",")) {
                var cleaned = part.strip();
                if (!cleaned.isEmpty() && !machineIds.contains(cleaned)) {
                    machineIds.add(cleaned);
                }
            }
        }
        boolean includeResources = !attacksOnly;
        boolean includeAttacks = !resourcesOnly;
        if (!includeResources && !includeAttacks) {
            throw new MonitorConfigException("nothing to collect");
        }
        var monitorOnceValue = env.get("AIOPS_MONITOR_ONCE");
        if (
            monitorOnceValue != null
                && ONCE_VALUES.contains(
                    monitorOnceValue.toLowerCase(Locale.ROOT)
                )
        ) {
            once = true;
        }
        return new Loaded(
            new MonitorConfig(
                registry,
                apiUrl,
                tokenEnv,
                interval,
                attackInterval,
                timeout,
                windowDays,
                machineIds,
                includeResources,
                includeAttacks
            ),
            once
        );
    }

    private static final java.util.Set<String> ONCE_VALUES = java.util.Set.of(
        "1",
        "true",
        "yes"
    );

    private static double positive(
        String raw,
        double fallback,
        String name
    ) {
        if (raw == null) {
            return fallback;
        }
        double value;
        try {
            value = Double.parseDouble(raw.strip());
        } catch (NumberFormatException exception) {
            throw new MonitorConfigException(
                name + " must be a positive number"
            );
        }
        if (!Double.isFinite(value) || value <= 0) {
            throw new MonitorConfigException(
                name + " must be a positive number"
            );
        }
        return value;
    }

    private static String firstNonEmpty(String... values) {
        for (var value : values) {
            if (value != null && !value.isEmpty()) {
                return value;
            }
        }
        return "";
    }
}
