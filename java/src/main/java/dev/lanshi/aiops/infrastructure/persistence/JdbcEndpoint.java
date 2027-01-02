package dev.lanshi.aiops.infrastructure.persistence;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;

/**
 * Converts platform database URLs into JDBC endpoints.
 */
public record JdbcEndpoint(
    Kind kind,
    String jdbcUrl,
    String username,
    String password,
    String sqlitePath
) {

    public enum Kind {
        SQLITE,
        POSTGRESQL
    }

    public static JdbcEndpoint fromDatabaseUrl(String databaseUrl) {
        if (databaseUrl == null || databaseUrl.isBlank()) {
            throw new IllegalArgumentException("database URL must not be blank");
        }
        if (databaseUrl.startsWith("sqlite:")) {
            return sqlite(databaseUrl);
        }
        if (databaseUrl.startsWith("postgres://")
            || databaseUrl.startsWith("postgresql://")
            || databaseUrl.startsWith("postgresql+psycopg://")) {
            return postgresql(databaseUrl);
        }
        throw new IllegalArgumentException(
            "Unsupported database URL scheme: " + databaseUrl
        );
    }

    private static JdbcEndpoint sqlite(String url) {
        if (url.equals("sqlite://")
            || url.equals("sqlite:///:memory:")
            || url.equals("sqlite://:memory:")) {
            return new JdbcEndpoint(
                Kind.SQLITE,
                "jdbc:sqlite::memory:",
                null,
                null,
                null
            );
        }
        if (!url.startsWith("sqlite:///")) {
            throw new IllegalArgumentException("Unsupported sqlite URL: " + url);
        }
        var path = url.substring("sqlite:///".length());
        if (path.isEmpty()) {
            return new JdbcEndpoint(
                Kind.SQLITE,
                "jdbc:sqlite::memory:",
                null,
                null,
                null
            );
        }
        if (path.equals(":memory:")) {
            return new JdbcEndpoint(
                Kind.SQLITE,
                "jdbc:sqlite::memory:",
                null,
                null,
                null
            );
        }
        return new JdbcEndpoint(
            Kind.SQLITE,
            "jdbc:sqlite:" + path,
            null,
            null,
            path
        );
    }

    private static JdbcEndpoint postgresql(String url) {
        var normalized = url;
        if (normalized.startsWith("postgres://")) {
            normalized = "postgresql://" + normalized.substring("postgres://".length());
        } else if (normalized.startsWith("postgresql+psycopg://")) {
            normalized = "postgresql://"
                + normalized.substring("postgresql+psycopg://".length());
        }
        URI uri;
        try {
            uri = URI.create(normalized);
        } catch (IllegalArgumentException exception) {
            throw new IllegalArgumentException("Invalid PostgreSQL URL", exception);
        }
        var host = uri.getHost();
        if (host == null || host.isEmpty()) {
            throw new IllegalArgumentException("PostgreSQL URL is missing host");
        }
        var port = uri.getPort();
        var path = uri.getRawPath() == null ? "" : uri.getRawPath();
        var query = uri.getRawQuery();
        var jdbc = new StringBuilder("jdbc:postgresql://").append(host);
        if (port > 0) {
            jdbc.append(':').append(port);
        }
        if (!path.isEmpty()) {
            jdbc.append(path);
        }
        if (query != null && !query.isEmpty()) {
            jdbc.append('?').append(query);
        }
        String username = null;
        String password = null;
        var userInfo = uri.getRawUserInfo();
        if (userInfo != null && !userInfo.isEmpty()) {
            int separator = userInfo.indexOf(':');
            if (separator >= 0) {
                username = decode(userInfo.substring(0, separator));
                password = decode(userInfo.substring(separator + 1));
            } else {
                username = decode(userInfo);
            }
        }
        return new JdbcEndpoint(
            Kind.POSTGRESQL,
            jdbc.toString(),
            username,
            password,
            null
        );
    }

    private static String decode(String value) {
        return URLDecoder.decode(value, StandardCharsets.UTF_8);
    }
}
