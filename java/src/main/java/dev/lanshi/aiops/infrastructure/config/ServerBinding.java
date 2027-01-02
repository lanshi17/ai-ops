package dev.lanshi.aiops.infrastructure.config;

import java.util.Map;

/**
 * Resolves the HTTP bind host/port from environment variables.
 */
public final class ServerBinding {

    private ServerBinding() {}

    public static String resolveBindHost() {
        return resolveBindHost(System.getenv());
    }

    public static String resolveBindHost(Map<String, String> env) {
        var host = env.get("AIOPS_HOST");
        return host == null || host.isEmpty() ? "127.0.0.1" : host;
    }

    public static int resolveBindPort() {
        return resolveBindPort(System.getenv());
    }

    public static int resolveBindPort(Map<String, String> env) {
        var raw = env.get("PORT");
        if (raw == null || raw.isEmpty()) {
            raw = env.get("AIOPS_PORT");
        }
        if (raw == null || raw.isEmpty()) {
            return 8080;
        }
        try {
            int port = Integer.parseInt(raw.trim());
            return port >= 1 && port <= 65535 ? port : 8080;
        } catch (NumberFormatException exception) {
            return 8080;
        }
    }
}
