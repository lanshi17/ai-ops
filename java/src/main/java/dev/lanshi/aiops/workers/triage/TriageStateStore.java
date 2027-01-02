package dev.lanshi.aiops.workers.triage;

import dev.lanshi.aiops.domain.time.Timestamps;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import dev.lanshi.aiops.infrastructure.security.Redactor;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import tools.jackson.databind.json.JsonMapper;

/**
 * Durable SQLite state for triage stages and recovery feedback retries.
 */
public final class TriageStateStore implements AutoCloseable {

    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );
    private final String path;
    private final Connection connection;
    private final Connection feedbackConnection;
    private final Object stateLock = new Object();
    private final Object feedbackLock = new Object();

    public TriageStateStore(String path) {
        this.path = path;
        try {
            if (!":memory:".equals(path)) {
                var parent = Path.of(path).toAbsolutePath().getParent();
                if (parent != null) {
                    Files.createDirectories(parent);
                }
            }
            this.connection = open(path);
            this.feedbackConnection = open(
                ":memory:".equals(path) ? ":memory:" : path + ".feedback"
            );
            connection.setAutoCommit(false);
            feedbackConnection.setAutoCommit(false);
            execute(
                connection,
                "PRAGMA busy_timeout=5000"
            );
            execute(
                feedbackConnection,
                "PRAGMA busy_timeout=5000"
            );
            execute(
                connection,
                """
                CREATE TABLE IF NOT EXISTS triage_state (
                    incident_id TEXT PRIMARY KEY,
                    stage TEXT NOT NULL,
                    action TEXT,
                    target TEXT,
                    params_json TEXT,
                    approval_id TEXT,
                    reason TEXT,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT,
                    updated_at TEXT NOT NULL
                )
                """
            );
            execute(
                feedbackConnection,
                """
                CREATE TABLE IF NOT EXISTS recovery_feedback (
                    incident_id TEXT PRIMARY KEY,
                    job_id TEXT,
                    action TEXT,
                    target TEXT,
                    context_json TEXT,
                    status TEXT NOT NULL DEFAULT 'pending',
                    attempts INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            );
            connection.commit();
            feedbackConnection.commit();
        } catch (SQLException | IOException exception) {
            throw new IllegalStateException(
                "Unable to initialize triage state store",
                exception
            );
        }
    }

    public String path() {
        return path;
    }

    @Override
    public void close() {
        try {
            connection.close();
        } catch (SQLException ignored) {
            // Best-effort close.
        }
        try {
            feedbackConnection.close();
        } catch (SQLException ignored) {
            // Best-effort close.
        }
    }

    public Map<String, Object> get(String incidentId) {
        synchronized (stateLock) {
            try (
                var statement = connection.prepareStatement(
                    "SELECT incident_id, stage, action, target, params_json, "
                        + "approval_id, reason, attempts, last_error, updated_at "
                        + "FROM triage_state WHERE incident_id = ?"
                )
            ) {
                statement.setString(1, incidentId);
                try (var result = statement.executeQuery()) {
                    if (!result.next()) {
                        return null;
                    }
                    Object params = null;
                    var paramsJson = result.getString("params_json");
                    if (paramsJson != null && !paramsJson.isEmpty()) {
                        try {
                            params = CODEC.readValue(paramsJson);
                        } catch (RuntimeException ignored) {
                            params = null;
                        }
                    }
                    var item = new LinkedHashMap<String, Object>();
                    item.put("incident_id", result.getString("incident_id"));
                    item.put("stage", result.getString("stage"));
                    item.put("action", result.getString("action"));
                    item.put("target", result.getString("target"));
                    item.put("params", params);
                    item.put("approval_id", result.getString("approval_id"));
                    item.put("reason", result.getString("reason"));
                    item.put("attempts", result.getInt("attempts"));
                    item.put("last_error", result.getString("last_error"));
                    item.put("updated_at", result.getString("updated_at"));
                    return item;
                }
            } catch (SQLException exception) {
                throw new IllegalStateException(
                    "Unable to read triage state",
                    exception
                );
            }
        }
    }

    public Map<String, Object> put(Map<String, Object> record) {
        var params = record.get("params");
        var paramsJson = params == null
            ? null
            : CODEC.write(params);
        var updatedAt = Timestamps.isoformatZ(Timestamps.utcNow());
        synchronized (stateLock) {
            try (
                var statement = connection.prepareStatement(
                    """
                    INSERT INTO triage_state (
                        incident_id, stage, action, target, params_json,
                        approval_id, reason, attempts, last_error, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(incident_id) DO UPDATE SET
                        stage=excluded.stage,
                        action=excluded.action,
                        target=excluded.target,
                        params_json=excluded.params_json,
                        approval_id=excluded.approval_id,
                        reason=excluded.reason,
                        attempts=excluded.attempts,
                        last_error=excluded.last_error,
                        updated_at=excluded.updated_at
                    """
                )
            ) {
                statement.setString(
                    1,
                    String.valueOf(record.get("incident_id"))
                );
                statement.setString(
                    2,
                    String.valueOf(record.get("stage"))
                );
                statement.setString(
                    3,
                    stringOrNull(record.get("action"))
                );
                statement.setString(
                    4,
                    stringOrNull(record.get("target"))
                );
                statement.setString(5, paramsJson);
                statement.setString(
                    6,
                    stringOrNull(record.get("approval_id"))
                );
                statement.setString(
                    7,
                    stringOrNull(record.get("reason"))
                );
                statement.setInt(8, attempts(record.get("attempts")));
                statement.setString(
                    9,
                    stringOrNull(record.get("last_error"))
                );
                statement.setString(10, updatedAt);
                statement.executeUpdate();
                connection.commit();
            } catch (SQLException exception) {
                throw new IllegalStateException(
                    "Unable to write triage state",
                    exception
                );
            }
        }
        var result = new LinkedHashMap<String, Object>(record);
        result.put("updated_at", updatedAt);
        return result;
    }

    public List<Map<String, Object>> pending() {
        synchronized (stateLock) {
            try (
                var statement = connection.prepareStatement(
                    "SELECT incident_id FROM triage_state "
                        + "WHERE stage != 'done' ORDER BY updated_at"
                );
                var rows = statement.executeQuery()
            ) {
                var ids = new ArrayList<String>();
                while (rows.next()) {
                    ids.add(rows.getString(1));
                }
                var result = new ArrayList<Map<String, Object>>();
                for (var id : ids) {
                    var item = get(id);
                    if (item != null) {
                        result.add(item);
                    }
                }
                return result;
            } catch (SQLException exception) {
                throw new IllegalStateException(
                    "Unable to list triage state",
                    exception
                );
            }
        }
    }

    public Map<String, Object> getRecoveryFeedback(String incidentId) {
        synchronized (feedbackLock) {
            try (
                var statement = feedbackConnection.prepareStatement(
                    "SELECT incident_id, job_id, action, target, context_json, "
                        + "status, attempts, last_error, created_at, updated_at "
                        + "FROM recovery_feedback WHERE incident_id = ?"
                )
            ) {
                statement.setString(1, incidentId);
                try (var result = statement.executeQuery()) {
                    if (!result.next()) {
                        return null;
                    }
                    Object context = null;
                    var contextJson = result.getString("context_json");
                    if (contextJson != null && !contextJson.isEmpty()) {
                        try {
                            context = CODEC.readValue(contextJson);
                        } catch (RuntimeException ignored) {
                            context = null;
                        }
                    }
                    var item = new LinkedHashMap<String, Object>();
                    item.put("incident_id", result.getString("incident_id"));
                    item.put("job_id", result.getString("job_id"));
                    item.put("action", result.getString("action"));
                    item.put("target", result.getString("target"));
                    item.put("context", context);
                    item.put("status", result.getString("status"));
                    item.put("attempts", result.getInt("attempts"));
                    item.put("last_error", result.getString("last_error"));
                    item.put("created_at", result.getString("created_at"));
                    item.put("updated_at", result.getString("updated_at"));
                    return item;
                }
            } catch (SQLException exception) {
                throw new IllegalStateException(
                    "Unable to read recovery feedback",
                    exception
                );
            }
        }
    }

    public Map<String, Object> putRecoveryFeedback(
        Map<String, Object> record
    ) {
        var incidentId = String.valueOf(record.get("incident_id"));
        var existing = getRecoveryFeedback(incidentId);
        var now = Timestamps.isoformatZ(Timestamps.utcNow());
        var createdRaw = record.get("created_at");
        var createdAt = truthy(createdRaw)
            ? String.valueOf(createdRaw)
            : existing != null && truthy(existing.get("created_at"))
                ? String.valueOf(existing.get("created_at"))
                : now;
        var context = record.get("context");
        var contextJson = context == null
            ? null
            : CODEC.write(Redactor.redactData(context));
        var statusRaw = record.get("status");
        var status = truthy(statusRaw)
            ? String.valueOf(statusRaw)
            : "pending";
        synchronized (feedbackLock) {
            try (
                var statement = feedbackConnection.prepareStatement(
                    """
                    INSERT INTO recovery_feedback (
                        incident_id, job_id, action, target, context_json,
                        status, attempts, last_error, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(incident_id) DO UPDATE SET
                        job_id=excluded.job_id,
                        action=excluded.action,
                        target=excluded.target,
                        context_json=excluded.context_json,
                        status=excluded.status,
                        attempts=excluded.attempts,
                        last_error=excluded.last_error,
                        updated_at=excluded.updated_at
                    """
                )
            ) {
                statement.setString(1, incidentId);
                statement.setString(2, stringOrNull(record.get("job_id")));
                statement.setString(3, stringOrNull(record.get("action")));
                statement.setString(4, stringOrNull(record.get("target")));
                statement.setString(5, contextJson);
                statement.setString(6, status);
                statement.setInt(7, attempts(record.get("attempts")));
                statement.setString(
                    8,
                    stringOrNull(record.get("last_error"))
                );
                statement.setString(9, createdAt);
                statement.setString(10, now);
                statement.executeUpdate();
                feedbackConnection.commit();
            } catch (SQLException exception) {
                throw new IllegalStateException(
                    "Unable to write recovery feedback",
                    exception
                );
            }
        }
        var result = new LinkedHashMap<String, Object>(record);
        result.put("created_at", createdAt);
        result.put("updated_at", now);
        return result;
    }

    public void deleteRecoveryFeedback(String incidentId) {
        synchronized (feedbackLock) {
            try (
                var statement = feedbackConnection.prepareStatement(
                    "DELETE FROM recovery_feedback WHERE incident_id = ?"
                )
            ) {
                statement.setString(1, incidentId);
                statement.executeUpdate();
                feedbackConnection.commit();
            } catch (SQLException exception) {
                throw new IllegalStateException(
                    "Unable to delete recovery feedback",
                    exception
                );
            }
        }
    }

    public List<Map<String, Object>> pendingRecoveryFeedback() {
        synchronized (feedbackLock) {
            try (
                var statement = feedbackConnection.prepareStatement(
                    "SELECT incident_id FROM recovery_feedback "
                        + "WHERE status = 'pending' ORDER BY updated_at"
                );
                var rows = statement.executeQuery()
            ) {
                var ids = new ArrayList<String>();
                while (rows.next()) {
                    ids.add(rows.getString(1));
                }
                var result = new ArrayList<Map<String, Object>>();
                for (var id : ids) {
                    var item = getRecoveryFeedback(id);
                    if (item != null) {
                        result.add(item);
                    }
                }
                return result;
            } catch (SQLException exception) {
                throw new IllegalStateException(
                    "Unable to list recovery feedback",
                    exception
                );
            }
        }
    }

    public int pruneFinished(int retentionDays, Instant now) {
        int days = Math.max(1, retentionDays);
        var current = now == null ? Timestamps.utcNow() : now;
        var cutoff = Timestamps.isoformatZ(
            current.minus(days, ChronoUnit.DAYS)
        );
        int deleted = 0;
        synchronized (stateLock) {
            try (
                var statement = connection.prepareStatement(
                    "DELETE FROM triage_state WHERE stage = 'done' "
                        + "AND updated_at < ?"
                )
            ) {
                statement.setString(1, cutoff);
                deleted += statement.executeUpdate();
                connection.commit();
            } catch (SQLException exception) {
                throw new IllegalStateException(
                    "Unable to prune triage state",
                    exception
                );
            }
        }
        synchronized (feedbackLock) {
            try (
                var statement = feedbackConnection.prepareStatement(
                    "DELETE FROM recovery_feedback WHERE status = 'sent' "
                        + "AND updated_at < ?"
                )
            ) {
                statement.setString(1, cutoff);
                deleted += statement.executeUpdate();
                feedbackConnection.commit();
            } catch (SQLException exception) {
                throw new IllegalStateException(
                    "Unable to prune recovery feedback",
                    exception
                );
            }
        }
        return deleted;
    }

    private static Connection open(String path) throws SQLException {
        return DriverManager.getConnection("jdbc:sqlite:" + path);
    }

    private static void execute(Connection connection, String sql)
        throws SQLException {
        try (var statement = connection.createStatement()) {
            statement.execute(sql);
        }
    }

    private static int attempts(Object value) {
        return value instanceof Number number
            ? number.intValue()
            : 0;
    }

    private static String stringOrNull(Object value) {
        return value == null ? null : String.valueOf(value);
    }

    private static boolean truthy(Object value) {
        if (value == null) {
            return false;
        }
        if (value instanceof String text) {
            return !text.isEmpty();
        }
        if (value instanceof Boolean flag) {
            return flag;
        }
        if (value instanceof Number number) {
            return number.doubleValue() != 0.0;
        }
        return true;
    }
}
