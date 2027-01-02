package dev.lanshi.aiops.infrastructure.persistence;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import dev.lanshi.aiops.infrastructure.config.Settings;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Comparator;
import java.util.HashSet;
import java.util.Set;
import java.util.function.Supplier;
import org.sqlite.SQLiteConfig;
import org.sqlite.SQLiteDataSource;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.init.ScriptUtils;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * JDBC database runtime with SQLite/PostgreSQL support and transaction helper.
 */
public final class Database implements AutoCloseable {

    private static final String SQLITE_SCHEMA = "db/schema-sqlite.sql";

    private final HikariDataSource dataSource;
    private final JdbcTemplate jdbc;
    private final TransactionTemplate transactions;
    private final JdbcEndpoint.Kind kind;

    private Database(
        HikariDataSource dataSource,
        JdbcEndpoint.Kind kind
    ) {
        this.dataSource = dataSource;
        this.kind = kind;
        this.jdbc = new JdbcTemplate(dataSource);
        this.transactions = new TransactionTemplate(
            new DataSourceTransactionManager(dataSource)
        );
    }

    public static Database open(Settings settings) {
        return open(settings.databaseUrl());
    }

    public static Database open(String databaseUrl) {
        var endpoint = JdbcEndpoint.fromDatabaseUrl(databaseUrl);
        return switch (endpoint.kind()) {
            case SQLITE -> openSqlite(endpoint);
            case POSTGRESQL -> openPostgresql(endpoint);
        };
    }

    private static Database openSqlite(JdbcEndpoint endpoint) {
        var sqlitePath = endpoint.sqlitePath();
        if (sqlitePath != null && !sqlitePath.equals(":memory:")) {
            var parent = Path.of(sqlitePath).toAbsolutePath().getParent();
            if (parent != null) {
                try {
                    Files.createDirectories(parent);
                } catch (IOException exception) {
                    throw new IllegalStateException(
                        "Failed to create SQLite directory",
                        exception
                    );
                }
            }
        }
        var sqliteConfig = new SQLiteConfig();
        sqliteConfig.enforceForeignKeys(true);
        sqliteConfig.setBusyTimeout(5000);
        var sqliteDataSource = new SQLiteDataSource(sqliteConfig);
        sqliteDataSource.setUrl(endpoint.jdbcUrl());
        var hikari = new HikariConfig();
        hikari.setDataSource(sqliteDataSource);
        hikari.setPoolName("aiops-sqlite");
        hikari.setMaximumPoolSize(sqlitePath == null ? 1 : 8);
        hikari.setConnectionTimeout(30_000);
        return new Database(
            new HikariDataSource(hikari),
            JdbcEndpoint.Kind.SQLITE
        );
    }

    private static Database openPostgresql(JdbcEndpoint endpoint) {
        var hikari = new HikariConfig();
        hikari.setJdbcUrl(endpoint.jdbcUrl());
        if (endpoint.username() != null) {
            hikari.setUsername(endpoint.username());
        }
        if (endpoint.password() != null) {
            hikari.setPassword(endpoint.password());
        }
        hikari.setPoolName("aiops-postgresql");
        hikari.setMaximumPoolSize(10);
        hikari.setConnectionTimeout(30_000);
        return new Database(
            new HikariDataSource(hikari),
            JdbcEndpoint.Kind.POSTGRESQL
        );
    }

    public JdbcTemplate jdbc() {
        return jdbc;
    }

    public JdbcEndpoint.Kind kind() {
        return kind;
    }

    public <T> T inTransaction(Supplier<T> action) {
        return transactions.execute(status -> action.get());
    }

    public void runInTransaction(Runnable action) {
        transactions.executeWithoutResult(status -> action.run());
    }

    public boolean healthy() {
        try {
            jdbc.queryForObject("SELECT 1", Integer.class);
            return true;
        } catch (RuntimeException exception) {
            return false;
        }
    }

    public void initializeSchema(Settings settings) {
        switch (kind) {
            case SQLITE -> initializeSqliteSchema();
            case POSTGRESQL -> initializePostgresSchema(settings);
        }
    }

    private void initializeSqliteSchema() {
        jdbc.execute((Connection connection) -> {
            applySqliteCompatibility(connection);
            ScriptUtils.executeSqlScript(
                connection,
                new ClassPathResource(SQLITE_SCHEMA)
            );
            return null;
        });
    }

    private void initializePostgresSchema(Settings settings) {
        var migrationsDir = Path.of(settings.repositoryRoot())
            .resolve("migrations")
            .resolve("postgres");
        if (!Files.isDirectory(migrationsDir)) {
            throw new IllegalStateException(
                "PostgreSQL migrations directory not found: " + migrationsDir
            );
        }
        try (var files = Files.list(migrationsDir)) {
            var scripts = files
                .filter(path -> path.getFileName().toString().endsWith(".sql"))
                .sorted(Comparator.comparing(path -> path.getFileName().toString()))
                .toList();
            for (var script : scripts) {
                var sql = Files.readString(script, StandardCharsets.UTF_8);
                try (var connection = dataSource.getConnection();
                    var statement = connection.createStatement()) {
                    statement.execute(sql);
                } catch (SQLException exception) {
                    throw new IllegalStateException(
                        "Failed to execute migration " + script.getFileName(),
                        exception
                    );
                }
            }
        } catch (IOException exception) {
            throw new IllegalStateException(
                "Failed to read PostgreSQL migrations",
                exception
            );
        }
    }

    private void applySqliteCompatibility(Connection connection) throws SQLException {
        if (tableExists(connection, "users")) {
            var columns = columns(connection, "users");
            if (!columns.contains("machine_scope")) {
                execute(
                    connection,
                    "ALTER TABLE users ADD COLUMN machine_scope JSON NOT NULL DEFAULT '[]'"
                );
            }
            if (!columns.contains("password_hash")) {
                execute(
                    connection,
                    "ALTER TABLE users ADD COLUMN password_hash VARCHAR(512)"
                );
            }
        }
        if (tableExists(connection, "incident_approvals")) {
            if (!columns(connection, "incident_approvals").contains("reminded_at")) {
                execute(
                    connection,
                    "ALTER TABLE incident_approvals ADD COLUMN reminded_at DATETIME"
                );
            }
        }
        if (tableExists(connection, "incidents")) {
            var columns = columns(connection, "incidents");
            if (!columns.contains("machine_id")) {
                execute(
                    connection,
                    "ALTER TABLE incidents ADD COLUMN machine_id VARCHAR(64)"
                );
            }
            if (!columns.contains("triage_guidance")) {
                execute(
                    connection,
                    "ALTER TABLE incidents ADD COLUMN triage_guidance JSON"
                );
            }
            if (!columns.contains("dsh_pi_permission_mode")) {
                execute(
                    connection,
                    "ALTER TABLE incidents ADD COLUMN dsh_pi_permission_mode VARCHAR(32)"
                );
            }
        }
    }

    private static boolean tableExists(Connection connection, String table)
        throws SQLException {
        try (var statement = connection.prepareStatement(
            "SELECT name FROM sqlite_master WHERE type='table' AND name=?"
        )) {
            statement.setString(1, table);
            try (var result = statement.executeQuery()) {
                return result.next();
            }
        }
    }

    private static Set<String> columns(Connection connection, String table)
        throws SQLException {
        var names = new HashSet<String>();
        try (var statement = connection.createStatement();
            var result = statement.executeQuery("PRAGMA table_info(" + table + ")")) {
            while (result.next()) {
                names.add(result.getString("name"));
            }
        }
        return names;
    }

    private static void execute(Connection connection, String sql)
        throws SQLException {
        try (var statement = connection.createStatement()) {
            statement.execute(sql);
        }
    }

    @Override
    public void close() {
        dataSource.close();
    }
}
