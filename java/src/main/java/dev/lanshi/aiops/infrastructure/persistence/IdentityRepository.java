package dev.lanshi.aiops.infrastructure.persistence;

import dev.lanshi.aiops.domain.time.Timestamps;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import java.sql.PreparedStatement;
import java.sql.Statement;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.stereotype.Repository;

/**
 * JDBC repository for users, API tokens and platform administration audit.
 */
@Repository
public final class IdentityRepository {

    private static final String USER_COLUMNS =
        "id, user_id, username, display_name, role, active, machine_scope, "
            + "password_hash, created_at, updated_at";
    private static final String TOKEN_COLUMNS =
        "id, token_id, user_id, label, token_hash, token_prefix, created_at, "
            + "expires_at, revoked_at, last_used_at";
    private static final String AUDIT_COLUMNS =
        "id, actor, actor_role, action, resource_type, resource_id, details, "
            + "request_id, created_at";
    private static final String SESSION_COLUMNS =
        "id, session_id, user_id, session_hash, created_at, expires_at, revoked_at";

    private final JdbcTemplate jdbc;
    private final JsonCodec json;
    private final RowMapper<UserRecord> userMapper;
    private final RowMapper<UserTokenRecord> tokenMapper;
    private final RowMapper<PlatformAuditEventRecord> auditMapper;
    private final RowMapper<UserSessionRecord> sessionMapper;

    public IdentityRepository(Database database, JsonCodec json) {
        this.jdbc = database.jdbc();
        this.json = json;
        this.userMapper = (result, rowNum) ->
            new UserRecord(
                result.getLong("id"),
                result.getString("user_id"),
                result.getString("username"),
                result.getString("display_name"),
                result.getString("role"),
                result.getBoolean("active"),
                readStringList(result.getString("machine_scope")),
                result.getString("password_hash"),
                parseInstant(result.getString("created_at")),
                parseInstant(result.getString("updated_at"))
            );
        this.tokenMapper = (result, rowNum) ->
            new UserTokenRecord(
                result.getLong("id"),
                result.getString("token_id"),
                result.getString("user_id"),
                result.getString("label"),
                result.getString("token_hash"),
                result.getString("token_prefix"),
                parseInstant(result.getString("created_at")),
                parseInstant(result.getString("expires_at")),
                parseInstant(result.getString("revoked_at")),
                parseInstant(result.getString("last_used_at"))
            );
        this.auditMapper = (result, rowNum) ->
            new PlatformAuditEventRecord(
                result.getLong("id"),
                result.getString("actor"),
                result.getString("actor_role"),
                result.getString("action"),
                result.getString("resource_type"),
                result.getString("resource_id"),
                readMap(result.getString("details")),
                result.getString("request_id"),
                parseInstant(result.getString("created_at"))
            );
        this.sessionMapper = (result, rowNum) ->
            new UserSessionRecord(
                result.getLong("id"),
                result.getString("session_id"),
                result.getString("user_id"),
                result.getString("session_hash"),
                parseInstant(result.getString("created_at")),
                parseInstant(result.getString("expires_at")),
                parseInstant(result.getString("revoked_at"))
            );
    }

    public Optional<UserRecord> findUserById(String userId) {
        return jdbc
            .query(
                "SELECT " + USER_COLUMNS + " FROM users WHERE user_id = ?",
                userMapper,
                userId
            )
            .stream()
            .findFirst();
    }

    public Optional<UserRecord> findUserByUsername(String username) {
        return jdbc
            .query(
                "SELECT " + USER_COLUMNS + " FROM users WHERE username = ?",
                userMapper,
                username
            )
            .stream()
            .findFirst();
    }

    public long insertUser(UserRecord user) {
        var sql =
            "INSERT INTO users (user_id, username, display_name, role, active, "
                + "machine_scope, password_hash, created_at, updated_at) "
                + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)";
        var keyHolder = new GeneratedKeyHolder();
        jdbc.update(connection -> {
            PreparedStatement statement = connection.prepareStatement(
                sql,
                Statement.RETURN_GENERATED_KEYS
            );
            statement.setString(1, user.userId());
            statement.setString(2, user.username());
            statement.setString(3, user.displayName());
            statement.setString(4, user.role());
            statement.setBoolean(5, user.active());
            statement.setString(6, json.write(user.machineScope()));
            statement.setString(7, user.passwordHash());
            statement.setString(8, formatInstant(user.createdAt()));
            statement.setString(9, formatInstant(user.updatedAt()));
            return statement;
        }, keyHolder);
        return keyHolder.getKey().longValue();
    }

    public void updateUser(UserRecord user) {
        jdbc.update(
            "UPDATE users SET display_name = ?, role = ?, active = ?, "
                + "machine_scope = ?, password_hash = ?, updated_at = ? "
                + "WHERE user_id = ?",
            user.displayName(),
            user.role(),
            user.active(),
            json.write(user.machineScope()),
            user.passwordHash(),
            formatInstant(user.updatedAt()),
            user.userId()
        );
    }

    public List<UserRecord> listUsers(int limit, int offset) {
        return jdbc.query(
            "SELECT " + USER_COLUMNS
                + " FROM users ORDER BY created_at ASC, id ASC LIMIT ? OFFSET ?",
            userMapper,
            limit,
            offset
        );
    }

    public long countUsers() {
        Long count = jdbc.queryForObject(
            "SELECT COUNT(*) FROM users",
            Long.class
        );
        return count == null ? 0 : count;
    }

    public long countOtherActiveAdmins(String userId) {
        Long count = jdbc.queryForObject(
            "SELECT COUNT(*) FROM users WHERE active = ? AND role = ? "
                + "AND user_id <> ?",
            Long.class,
            true,
            "admin",
            userId
        );
        return count == null ? 0 : count;
    }

    // ------------------------------------------------------------------ tokens

    public long insertToken(UserTokenRecord token) {
        var sql =
            "INSERT INTO user_tokens (token_id, user_id, label, token_hash, "
                + "token_prefix, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)";
        var keyHolder = new GeneratedKeyHolder();
        jdbc.update(connection -> {
            PreparedStatement statement = connection.prepareStatement(
                sql,
                Statement.RETURN_GENERATED_KEYS
            );
            statement.setString(1, token.tokenId());
            statement.setString(2, token.userId());
            statement.setString(3, token.label());
            statement.setString(4, token.tokenHash());
            statement.setString(5, token.tokenPrefix());
            statement.setString(6, formatInstant(token.createdAt()));
            statement.setString(
                7,
                token.expiresAt() == null
                    ? null
                    : formatInstant(token.expiresAt())
            );
            return statement;
        }, keyHolder);
        return keyHolder.getKey().longValue();
    }

    public Optional<UserTokenRecord> findTokenByHash(String tokenHash) {
        return jdbc
            .query(
                "SELECT " + TOKEN_COLUMNS
                    + " FROM user_tokens WHERE token_hash = ?",
                tokenMapper,
                tokenHash
            )
            .stream()
            .findFirst();
    }

    public Optional<UserTokenRecord> findTokenForUser(
        String userId,
        String tokenId
    ) {
        return jdbc
            .query(
                "SELECT " + TOKEN_COLUMNS
                    + " FROM user_tokens WHERE user_id = ? AND token_id = ?",
                tokenMapper,
                userId,
                tokenId
            )
            .stream()
            .findFirst();
    }

    public List<UserTokenRecord> listTokens(String userId) {
        return jdbc.query(
            "SELECT " + TOKEN_COLUMNS
                + " FROM user_tokens WHERE user_id = ? "
                + "ORDER BY created_at DESC, id DESC",
            tokenMapper,
            userId
        );
    }

    public void updateToken(UserTokenRecord token) {
        jdbc.update(
            "UPDATE user_tokens SET revoked_at = ?, last_used_at = ? "
                + "WHERE token_id = ?",
            token.revokedAt() == null
                ? null
                : formatInstant(token.revokedAt()),
            token.lastUsedAt() == null
                ? null
                : formatInstant(token.lastUsedAt()),
            token.tokenId()
        );
    }

    // ------------------------------------------------------------------ sessions

    public long insertSession(UserSessionRecord session) {
        var sql =
            "INSERT INTO user_sessions (session_id, user_id, session_hash, "
                + "created_at, expires_at) VALUES (?, ?, ?, ?, ?)";
        var keyHolder = new GeneratedKeyHolder();
        jdbc.update(connection -> {
            PreparedStatement statement = connection.prepareStatement(
                sql,
                Statement.RETURN_GENERATED_KEYS
            );
            statement.setString(1, session.sessionId());
            statement.setString(2, session.userId());
            statement.setString(3, session.sessionHash());
            statement.setString(4, formatInstant(session.createdAt()));
            statement.setString(5, formatInstant(session.expiresAt()));
            return statement;
        }, keyHolder);
        return keyHolder.getKey().longValue();
    }

    public Optional<UserSessionRecord> findSessionByHash(String sessionHash) {
        return jdbc
            .query(
                "SELECT " + SESSION_COLUMNS
                    + " FROM user_sessions WHERE session_hash = ?",
                sessionMapper,
                sessionHash
            )
            .stream()
            .findFirst();
    }

    public void revokeSession(String sessionId, Instant now) {
        jdbc.update(
            "UPDATE user_sessions SET revoked_at = ? "
                + "WHERE session_id = ? AND revoked_at IS NULL",
            formatInstant(now),
            sessionId
        );
    }

    public void revokeActiveSessionsForUser(String userId, Instant now) {
        jdbc.update(
            "UPDATE user_sessions SET revoked_at = ? "
                + "WHERE user_id = ? AND revoked_at IS NULL",
            formatInstant(now),
            userId
        );
    }

    // ------------------------------------------------------------------ platform audit

    public long insertPlatformAuditEvent(
        String actor,
        String actorRole,
        String action,
        String resourceType,
        String resourceId,
        Map<String, Object> details,
        String requestId,
        Instant now
    ) {
        var sql =
            "INSERT INTO platform_audit_events (actor, actor_role, action, "
                + "resource_type, resource_id, details, request_id, created_at) "
                + "VALUES (?, ?, ?, ?, ?, ?, ?, ?)";
        var keyHolder = new GeneratedKeyHolder();
        jdbc.update(connection -> {
            PreparedStatement statement = connection.prepareStatement(
                sql,
                Statement.RETURN_GENERATED_KEYS
            );
            statement.setString(1, actor);
            statement.setString(2, actorRole);
            statement.setString(3, action);
            statement.setString(4, resourceType);
            statement.setString(5, resourceId);
            statement.setString(
                6,
                details == null ? null : json.write(details)
            );
            statement.setString(7, requestId);
            statement.setString(8, formatInstant(now));
            return statement;
        }, keyHolder);
        return keyHolder.getKey().longValue();
    }

    public List<PlatformAuditEventRecord> listPlatformAuditEvents(
        String actor,
        String action,
        String resourceType,
        String resourceId,
        Instant fromTime,
        Instant toTime,
        int limit,
        int offset
    ) {
        var conditions = new ArrayList<String>();
        var args = new ArrayList<Object>();
        if (actor != null && !actor.isEmpty()) {
            conditions.add("actor = ?");
            args.add(actor);
        }
        if (action != null && !action.isEmpty()) {
            conditions.add("action = ?");
            args.add(action);
        }
        if (resourceType != null && !resourceType.isEmpty()) {
            conditions.add("resource_type = ?");
            args.add(resourceType);
        }
        if (resourceId != null && !resourceId.isEmpty()) {
            conditions.add("resource_id = ?");
            args.add(resourceId);
        }
        if (fromTime != null) {
            conditions.add("created_at >= ?");
            args.add(formatInstant(fromTime));
        }
        if (toTime != null) {
            conditions.add("created_at <= ?");
            args.add(formatInstant(toTime));
        }
        var where = conditions.isEmpty()
            ? ""
            : " WHERE " + String.join(" AND ", conditions);
        args.add(limit);
        args.add(offset);
        return jdbc.query(
            "SELECT " + AUDIT_COLUMNS + " FROM platform_audit_events" + where
                + " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
            auditMapper,
            args.toArray()
        );
    }

    public long countPlatformAuditEvents(
        String actor,
        String action,
        String resourceType,
        String resourceId,
        Instant fromTime,
        Instant toTime
    ) {
        var conditions = new ArrayList<String>();
        var args = new ArrayList<Object>();
        if (actor != null && !actor.isEmpty()) {
            conditions.add("actor = ?");
            args.add(actor);
        }
        if (action != null && !action.isEmpty()) {
            conditions.add("action = ?");
            args.add(action);
        }
        if (resourceType != null && !resourceType.isEmpty()) {
            conditions.add("resource_type = ?");
            args.add(resourceType);
        }
        if (resourceId != null && !resourceId.isEmpty()) {
            conditions.add("resource_id = ?");
            args.add(resourceId);
        }
        if (fromTime != null) {
            conditions.add("created_at >= ?");
            args.add(formatInstant(fromTime));
        }
        if (toTime != null) {
            conditions.add("created_at <= ?");
            args.add(formatInstant(toTime));
        }
        var where = conditions.isEmpty()
            ? ""
            : " WHERE " + String.join(" AND ", conditions);
        Long count = jdbc.queryForObject(
            "SELECT COUNT(*) FROM platform_audit_events" + where,
            Long.class,
            args.toArray()
        );
        return count == null ? 0 : count;
    }

    private List<String> readStringList(String value) {
        if (value == null || value.isBlank()) {
            return List.of();
        }
        var parsed = json.readValue(value);
        if (parsed instanceof List<?> list) {
            return list.stream().map(String::valueOf).toList();
        }
        return List.of();
    }

    private Map<String, Object> readMap(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        return json.readMap(value);
    }

    private static Instant parseInstant(String value) {
        return Timestamps.parseDatetime(value);
    }

    private static String formatInstant(Instant value) {
        return Timestamps.isoformatZ(value);
    }
}
