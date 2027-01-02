package dev.lanshi.aiops.infrastructure.execution.action_wrapper;

import dev.lanshi.aiops.domain.time.Timestamps;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Map;
import tools.jackson.databind.json.JsonMapper;

/**
 * Durable standalone SQLite idempotency lock/result store for Action Wrapper.
 * It owns only the action_executions table and never stores control-plane data.
 */
public final class ActionIdempotencyStore implements AutoCloseable {

    public enum Outcome {
        NEW,
        COMPLETED,
        IN_PROGRESS
    }

    public record Decision(
        Outcome outcome,
        Map<String, Object> response,
        Integer exitCode
    ) {}

    private static final String CREATE_TABLE = """
        CREATE TABLE IF NOT EXISTS action_executions (
            idempotency_key TEXT PRIMARY KEY,
            request_hash TEXT NOT NULL,
            status TEXT NOT NULL,
            response_json TEXT,
            exit_code INTEGER,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """;

    private final Connection connection;
    private final JsonCodec codec;
    private boolean closed;

    public ActionIdempotencyStore(String dbPath) {
        this(
            dbPath,
            new JsonCodec(JsonMapper.builder().build())
        );
    }

    public ActionIdempotencyStore(String dbPath, JsonCodec codec) {
        this.codec = codec;
        if (!":memory:".equals(dbPath)) {
            var parent = Path.of(dbPath).toAbsolutePath().getParent();
            if (parent != null) {
                try {
                    Files.createDirectories(parent);
                } catch (java.io.IOException exception) {
                    throw new IllegalStateException(
                        "Failed to create action state directory",
                        exception
                    );
                }
            }
        }
        try {
            this.connection = DriverManager.getConnection(
                "jdbc:sqlite:" + dbPath
            );
            try (var statement = connection.createStatement()) {
                statement.execute("PRAGMA journal_mode=WAL");
                statement.execute("PRAGMA busy_timeout=10000");
                statement.execute(CREATE_TABLE);
            }
        } catch (SQLException exception) {
            throw new IllegalStateException(
                "Failed to open action idempotency store",
                exception
            );
        }
    }

    public synchronized Decision begin(
        String key,
        String requestHash
    ) {
        ensureOpen();
        var nowIso = Timestamps.isoformatZ(Timestamps.utcNow());
        try {
            execute("BEGIN IMMEDIATE");
            try {
                try (
                    var select = connection.prepareStatement(
                        "SELECT status, response_json, exit_code "
                            + "FROM action_executions "
                            + "WHERE idempotency_key = ?"
                    )
                ) {
                    select.setString(1, key);
                    try (ResultSet row = select.executeQuery()) {
                        if (row.next()) {
                            var status = row.getString("status");
                            var responseJson = row.getString(
                                "response_json"
                            );
                            var exitValue = row.getObject("exit_code");
                            Integer exitCode = exitValue
                                instanceof Number number
                                ? Integer.valueOf(number.intValue())
                                : null;
                            execute("COMMIT");
                            if ("in_progress".equals(status)) {
                                return new Decision(
                                    Outcome.IN_PROGRESS,
                                    null,
                                    null
                                );
                            }
                            var response = responseJson == null
                                || responseJson.isBlank()
                                ? null
                                : codec.readMap(responseJson);
                            return new Decision(
                                Outcome.COMPLETED,
                                response,
                                exitCode
                            );
                        }
                    }
                }
                try (
                    var insert = connection.prepareStatement(
                        "INSERT INTO action_executions "
                            + "(idempotency_key, request_hash, status, "
                            + "created_at, updated_at) "
                            + "VALUES (?, ?, 'in_progress', ?, ?)"
                    )
                ) {
                    insert.setString(1, key);
                    insert.setString(2, requestHash);
                    insert.setString(3, nowIso);
                    insert.setString(4, nowIso);
                    insert.executeUpdate();
                }
                execute("COMMIT");
                return new Decision(Outcome.NEW, null, null);
            } catch (RuntimeException | SQLException exception) {
                rollbackQuietly();
                throw exception;
            }
        } catch (SQLException exception) {
            throw new IllegalStateException(
                "Failed to begin action idempotency record",
                exception
            );
        }
    }

    public synchronized void finish(
        String key,
        String status,
        Map<String, Object> response,
        int exitCode
    ) {
        ensureOpen();
        var nowIso = Timestamps.isoformatZ(Timestamps.utcNow());
        try {
            execute("BEGIN IMMEDIATE");
            try (
                var update = connection.prepareStatement(
                    "UPDATE action_executions SET status = ?, "
                        + "response_json = ?, exit_code = ?, updated_at = ? "
                        + "WHERE idempotency_key = ?"
                )
            ) {
                update.setString(1, status);
                update.setString(2, codec.write(response));
                update.setInt(3, exitCode);
                update.setString(4, nowIso);
                update.setString(5, key);
                update.executeUpdate();
                execute("COMMIT");
            } catch (RuntimeException | SQLException exception) {
                rollbackQuietly();
                throw exception;
            }
        } catch (SQLException exception) {
            throw new IllegalStateException(
                "Failed to finish action idempotency record",
                exception
            );
        }
    }

    public synchronized Map<String, Object> get(String key) {
        ensureOpen();
        try (
            var select = connection.prepareStatement(
                "SELECT response_json FROM action_executions "
                    + "WHERE idempotency_key = ?"
            )
        ) {
            select.setString(1, key);
            try (ResultSet row = select.executeQuery()) {
                if (!row.next()) {
                    return null;
                }
                var responseJson = row.getString("response_json");
                if (responseJson == null || responseJson.isBlank()) {
                    return null;
                }
                return codec.readMap(responseJson);
            }
        } catch (SQLException exception) {
            throw new IllegalStateException(
                "Failed to read action idempotency record",
                exception
            );
        }
    }

    public synchronized boolean delete(String key) {
        ensureOpen();
        try (
            var delete = connection.prepareStatement(
                "DELETE FROM action_executions "
                    + "WHERE idempotency_key = ?"
            )
        ) {
            delete.setString(1, key);
            return delete.executeUpdate() > 0;
        } catch (SQLException exception) {
            throw new IllegalStateException(
                "Failed to delete action idempotency record",
                exception
            );
        }
    }

    public synchronized int pruneFinished(int retentionDays) {
        return pruneFinished(retentionDays, Instant.now());
    }

    public synchronized int pruneFinished(
        int retentionDays,
        Instant now
    ) {
        ensureOpen();
        int days = Math.max(1, retentionDays);
        var cutoff = Timestamps.isoformatZ(
            (now == null ? Instant.now() : now)
                .minus(days, ChronoUnit.DAYS)
        );
        try {
            execute("BEGIN IMMEDIATE");
            try (
                var delete = connection.prepareStatement(
                    "DELETE FROM action_executions WHERE status IN "
                        + "('completed', 'failed', 'aborted') "
                        + "AND updated_at < ?"
                )
            ) {
                delete.setString(1, cutoff);
                int deleted = delete.executeUpdate();
                execute("COMMIT");
                return deleted;
            } catch (RuntimeException | SQLException exception) {
                rollbackQuietly();
                throw exception;
            }
        } catch (SQLException exception) {
            throw new IllegalStateException(
                "Failed to prune action idempotency records",
                exception
            );
        }
    }

    @Override
    public synchronized void close() {
        if (closed) {
            return;
        }
        closed = true;
        try {
            connection.close();
        } catch (SQLException ignored) {
            // Closing an already-closed SQLite connection must not fail
            // wrapper cleanup.
        }
    }

    private void execute(String sql) throws SQLException {
        try (var statement = connection.createStatement()) {
            statement.execute(sql);
        }
    }

    private void rollbackQuietly() {
        try {
            execute("ROLLBACK");
        } catch (SQLException ignored) {
            // Preserve the original transaction failure.
        }
    }

    private void ensureOpen() {
        if (closed) {
            throw new IllegalStateException(
                "ActionIdempotencyStore is closed"
            );
        }
    }

}
