package dev.lanshi.aiops.infrastructure.persistence;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.lanshi.aiops.infrastructure.config.Settings;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.DriverManager;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class DatabaseTest {

    @TempDir
    Path tempDir;

    @Test
    void convertsSqliteAndPostgresUrlsToJdbcEndpoints() {
        var sqlite = JdbcEndpoint.fromDatabaseUrl("sqlite:///./data/aiops.db");
        assertThat(sqlite.kind()).isEqualTo(JdbcEndpoint.Kind.SQLITE);
        assertThat(sqlite.jdbcUrl()).isEqualTo("jdbc:sqlite:./data/aiops.db");
        assertThat(sqlite.sqlitePath()).isEqualTo("./data/aiops.db");

        var absolute = JdbcEndpoint.fromDatabaseUrl("sqlite:////tmp/aiops.db");
        assertThat(absolute.jdbcUrl()).isEqualTo("jdbc:sqlite:/tmp/aiops.db");
        assertThat(absolute.sqlitePath()).isEqualTo("/tmp/aiops.db");

        assertThat(JdbcEndpoint.fromDatabaseUrl("sqlite://").jdbcUrl())
            .isEqualTo("jdbc:sqlite::memory:");
        assertThat(JdbcEndpoint.fromDatabaseUrl("sqlite:///:memory:").jdbcUrl())
            .isEqualTo("jdbc:sqlite::memory:");

        var postgres = JdbcEndpoint.fromDatabaseUrl(
            "postgresql+psycopg://user%40x:pass%2Fword@db.example:5433/aiops?sslmode=require"
        );
        assertThat(postgres.kind()).isEqualTo(JdbcEndpoint.Kind.POSTGRESQL);
        assertThat(postgres.jdbcUrl())
            .isEqualTo("jdbc:postgresql://db.example:5433/aiops?sslmode=require");
        assertThat(postgres.username()).isEqualTo("user@x");
        assertThat(postgres.password()).isEqualTo("pass/word");

        var defaultPort = JdbcEndpoint.fromDatabaseUrl(
            "postgres://user:pass@db.example/aiops"
        );
        assertThat(defaultPort.jdbcUrl())
            .isEqualTo("jdbc:postgresql://db.example/aiops");
        assertThatThrownBy(() -> JdbcEndpoint.fromDatabaseUrl("mysql://host/db"))
            .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void initializesSqliteSchemaIdempotentlyAndRunsTransactions() {
        var dbPath = tempDir.resolve("nested/aiops.db");
        var settings = Settings.fromEnv(Map.of(
            "AIOPS_DATABASE_URL",
            "sqlite:///" + dbPath
        ));
        try (var database = Database.open(settings)) {
            database.initializeSchema(settings);
            database.initializeSchema(settings);
            assertThat(database.healthy()).isTrue();
            assertThat(database.kind()).isEqualTo(JdbcEndpoint.Kind.SQLITE);
            var tables = database.jdbc().queryForList(
                "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name",
                String.class
            );
            assertThat(tables).contains(
                "incidents",
                "incident_events",
                "incident_approvals",
                "idempotency_records",
                "users",
                "machines",
                "jobs",
                "outbox_events"
            );
            assertThat(Files.exists(dbPath)).isTrue();

            database.jdbc().update(
                "INSERT INTO users(user_id, username, display_name, role, active, machine_scope, created_at, updated_at) "
                    + "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                "u1",
                "alice",
                "Alice",
                "admin",
                true,
                "[]",
                "2026-12-21T00:00:00Z",
                "2026-12-21T00:00:00Z"
            );
            assertThatThrownBy(() -> database.runInTransaction(() -> {
                database.jdbc().update(
                    "INSERT INTO platform_audit_events(actor, actor_role, action, resource_type, resource_id, created_at) "
                        + "VALUES (?, ?, ?, ?, ?, ?)",
                    "alice",
                    "admin",
                    "test.rollback",
                    "Test",
                    "r1",
                    "2026-12-21T00:00:00Z"
                );
                throw new IllegalStateException("boom");
            })).isInstanceOf(IllegalStateException.class);
            assertThat(database.jdbc().queryForObject(
                "SELECT COUNT(*) FROM users WHERE user_id = 'u1'",
                Integer.class
            )).isEqualTo(1);
            assertThat(database.jdbc().queryForObject(
                "SELECT COUNT(*) FROM platform_audit_events",
                Integer.class
            )).isZero();

            // Foreign keys are enforced on every SQLite connection.
            assertThatThrownBy(() -> database.jdbc().update(
                "INSERT INTO user_tokens(token_id, user_id, label, token_hash, token_prefix, created_at) "
                    + "VALUES ('t1', 'missing-user', 'label', 'hash', 'prefix', '2026-12-21T00:00:00Z')"
            )).hasMessageContaining("FOREIGN KEY");
        }
    }

    @Test
    void addsMissingColumnsToLegacySqliteDatabases() throws Exception {
        var dbPath = tempDir.resolve("legacy.db");
        try (var connection = DriverManager.getConnection("jdbc:sqlite:" + dbPath);
            var statement = connection.createStatement()) {
            statement.execute(
                "CREATE TABLE users (id INTEGER PRIMARY KEY, user_id VARCHAR(64), username VARCHAR(128), display_name VARCHAR(256), role VARCHAR(32), active BOOLEAN, created_at DATETIME, updated_at DATETIME)"
            );
            statement.execute(
                "CREATE TABLE incidents (id INTEGER PRIMARY KEY, incident_id VARCHAR(64), source VARCHAR(64), fingerprint VARCHAR(256), service VARCHAR(256), target VARCHAR(256), severity VARCHAR(32), status VARCHAR(32), alert JSON, occurred_at DATETIME, created_at DATETIME, updated_at DATETIME, closed_at DATETIME, dedup_count INTEGER)"
            );
            statement.execute(
                "CREATE TABLE incident_approvals (id INTEGER PRIMARY KEY, approval_id VARCHAR(80), incident_id VARCHAR(64), action_kind VARCHAR(32), approved_action VARCHAR(128), approved_params_hash VARCHAR(80), decision VARCHAR(32), expires_at DATETIME, created_at DATETIME, notification_action_id VARCHAR(128))"
            );
        }
        var settings = Settings.fromEnv(Map.of(
            "AIOPS_DATABASE_URL",
            "sqlite:///" + dbPath
        ));
        try (var database = Database.open(settings)) {
            database.initializeSchema(settings);
            var columns = database.jdbc().queryForList(
                "PRAGMA table_info(incidents)"
            ).stream().map(row -> String.valueOf(row.get("name"))).toList();
            assertThat(columns).contains(
                "machine_id",
                "triage_guidance",
                "dsh_pi_permission_mode"
            );
            var userColumns = database.jdbc().queryForList(
                "PRAGMA table_info(users)"
            ).stream().map(row -> String.valueOf(row.get("name"))).toList();
            assertThat(userColumns).contains("machine_scope", "password_hash");
            var approvalColumns = database.jdbc().queryForList(
                "PRAGMA table_info(incident_approvals)"
            ).stream().map(row -> String.valueOf(row.get("name"))).toList();
            assertThat(approvalColumns).contains("reminded_at");
        }
    }

    @Test
    void inMemorySqliteWorksForUnitTests() {
        try (var database = Database.open("sqlite://")) {
            var settings = Settings.fromEnv(Map.of("AIOPS_DATABASE_URL", "sqlite://"));
            database.initializeSchema(settings);
            assertThat(database.healthy()).isTrue();
            assertThat(database.jdbc().queryForObject("SELECT 1", Integer.class))
                .isEqualTo(1);
        }
    }
}
