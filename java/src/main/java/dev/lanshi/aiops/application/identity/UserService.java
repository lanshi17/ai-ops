package dev.lanshi.aiops.application.identity;

import dev.lanshi.aiops.contracts.TokenCreate;
import dev.lanshi.aiops.contracts.UserCreate;
import dev.lanshi.aiops.contracts.UserUpdate;
import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import dev.lanshi.aiops.domain.time.Timestamps;
import dev.lanshi.aiops.infrastructure.persistence.Database;
import dev.lanshi.aiops.infrastructure.persistence.IdentityRepository;
import dev.lanshi.aiops.infrastructure.persistence.PlatformAuditEventRecord;
import dev.lanshi.aiops.infrastructure.persistence.UserRecord;
import dev.lanshi.aiops.infrastructure.persistence.UserSessionRecord;
import dev.lanshi.aiops.infrastructure.persistence.UserTokenRecord;
import dev.lanshi.aiops.infrastructure.security.PasswordHasher;
import dev.lanshi.aiops.infrastructure.security.Redactor;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;
import org.springframework.stereotype.Service;

/**
 * User, API token and platform administration audit use cases.
 */
@Service
public final class UserService {

    private static final Pattern USERNAME_RE = Pattern.compile(
        "^[a-z][a-z0-9_.-]{1,31}$"
    );
    private static final Pattern MACHINE_ID_RE = Pattern.compile(
        "^[a-z0-9][a-z0-9_.-]{0,63}$"
    );
    private static final List<String> ROLES = List.of("viewer", "operator", "admin");
    private static final String TOKEN_PREFIX = "aiops_";
    private static final String SESSION_PREFIX = "aiops_sid_";
    private static final int MAX_TOKEN_LENGTH = 512;
    private static final int MAX_SESSION_LENGTH = 256;
    private static final SecureRandom RANDOM = new SecureRandom();

    private final Database database;
    private final IdentityRepository repository;

    public UserService(Database database, IdentityRepository repository) {
        this.database = database;
        this.repository = repository;
    }

    public static Map<String, Object> userToDict(UserRecord user) {
        var map = new LinkedHashMap<String, Object>();
        map.put("user_id", user.userId());
        map.put("username", user.username());
        map.put("display_name", user.displayName());
        map.put("role", user.role());
        map.put("active", user.active());
        map.put("machine_scope", List.copyOf(user.machineScope()));
        map.put("created_at", Timestamps.isoformatZ(user.createdAt()));
        map.put("updated_at", Timestamps.isoformatZ(user.updatedAt()));
        return map;
    }

    public static Map<String, Object> tokenToDict(UserTokenRecord token) {
        var map = new LinkedHashMap<String, Object>();
        map.put("token_id", token.tokenId());
        map.put("user_id", token.userId());
        map.put("label", token.label());
        map.put("token_prefix", token.tokenPrefix());
        map.put("created_at", Timestamps.isoformatZ(token.createdAt()));
        map.put("expires_at", Timestamps.isoformatZ(token.expiresAt()));
        map.put("revoked_at", Timestamps.isoformatZ(token.revokedAt()));
        map.put("last_used_at", Timestamps.isoformatZ(token.lastUsedAt()));
        map.put("revoked", token.revokedAt() != null);
        map.put(
            "expired",
            token.expiresAt() != null
                && !token.expiresAt().isAfter(Timestamps.utcNow())
        );
        return map;
    }

    public static Map<String, Object> platformEventToDict(
        PlatformAuditEventRecord event
    ) {
        var map = new LinkedHashMap<String, Object>();
        map.put("id", event.id());
        map.put("actor", event.actor());
        map.put("actor_role", event.actorRole());
        map.put("action", event.action());
        map.put("resource_type", event.resourceType());
        map.put("resource_id", event.resourceId());
        map.put("details", event.details());
        map.put("request_id", event.requestId());
        map.put("created_at", Timestamps.isoformatZ(event.createdAt()));
        return map;
    }

    // ------------------------------------------------------------------ users

    public Map<String, Object> listUsers(int limit, int offset) {
        int cappedLimit = Math.max(1, Math.min(limit, 200));
        int cappedOffset = Math.max(0, offset);
        var users = repository
            .listUsers(cappedLimit, cappedOffset)
            .stream()
            .map(UserService::userToDict)
            .toList();
        var result = new LinkedHashMap<String, Object>();
        result.put("items", users);
        result.put("users", users);
        result.put("total", repository.countUsers());
        result.put("limit", cappedLimit);
        result.put("offset", cappedOffset);
        return result;
    }

    public Map<String, Object> getUser(String userId) {
        return userToDict(findUser(userId));
    }

    public Map<String, Object> createUser(
        UserCreate request,
        Principal actor,
        String requestId
    ) {
        return database.inTransaction(() -> {
            var username = validateUsername(request.username());
            var role = normalizeRole(request.role());
            var scope = normalizeMachineScope(request.machineScope());
            if (repository.findUserByUsername(username).isPresent()) {
                throw new ApiError(
                    ErrorCode.CONFLICT,
                    "Username already exists: " + username
                );
            }
            var now = Timestamps.utcNow();
            var displayName = request.displayName() == null
                || request.displayName().strip().isEmpty()
                ? username
                : request.displayName().strip();
            var user = new UserRecord(
                0,
                "USR-" + randomHex(5).toUpperCase(),
                username,
                displayName,
                role,
                Boolean.TRUE.equals(request.active()),
                scope,
                null,
                now,
                now
            );
            repository.insertUser(user);
            var inserted = repository
                .findUserByUsername(username)
                .orElseThrow(() -> new IllegalStateException("User insert failed"));
            long eventId = repository.insertPlatformAuditEvent(
                actor.username(),
                actor.role(),
                "user_created",
                "user",
                inserted.userId(),
                mapOf(
                    "username",
                    inserted.username(),
                    "role",
                    inserted.role(),
                    "active",
                    inserted.active(),
                    "machine_scope",
                    List.copyOf(inserted.machineScope())
                ),
                requestId,
                now
            );
            var data = userToDict(inserted);
            data.put("user", userToDict(inserted));
            data.put("audit_event_id", eventId);
            data.put("idempotent", false);
            return data;
        });
    }

    public Map<String, Object> updateUser(
        String userId,
        UserUpdate request,
        Principal actor,
        String requestId
    ) {
        return database.inTransaction(() -> {
            var user = findUser(userId);
            var newRole = request.role() != null
                ? normalizeRole(request.role())
                : user.role();
            boolean newActive = request.active() != null
                ? request.active()
                : user.active();
            var newScope = request.machineScope() != null
                ? normalizeMachineScope(request.machineScope())
                : user.machineScope();
            if (user.active()
                && user.role().equals("admin")
                && (!newActive || !newRole.equals("admin"))) {
                if (repository.countOtherActiveAdmins(user.userId()) == 0) {
                    throw new ApiError(
                        ErrorCode.CONFLICT,
                        "Cannot deactivate or demote the last active admin user"
                    );
                }
            }
            var changes = new LinkedHashMap<String, Object>();
            var newDisplayName = user.displayName();
            if (request.displayName() != null) {
                newDisplayName = request.displayName().strip();
                if (newDisplayName.isEmpty()) {
                    throw new ApiError(
                        ErrorCode.VALIDATION_ERROR,
                        "display_name must not be empty"
                    );
                }
                if (!newDisplayName.equals(user.displayName())) {
                    changes.put(
                        "display_name",
                        mapOf("from", user.displayName(), "to", newDisplayName)
                    );
                }
            }
            if (!newRole.equals(user.role())) {
                changes.put(
                    "role",
                    mapOf("from", user.role(), "to", newRole)
                );
            }
            if (newActive != user.active()) {
                changes.put(
                    "active",
                    mapOf("from", user.active(), "to", newActive)
                );
            }
            if (!newScope.equals(user.machineScope())) {
                changes.put(
                    "machine_scope",
                    mapOf(
                        "from",
                        List.copyOf(user.machineScope()),
                        "to",
                        List.copyOf(newScope)
                    )
                );
            }
            if (changes.isEmpty()) {
                var data = userToDict(user);
                data.put("user", userToDict(user));
                data.put("idempotent", true);
                return data;
            }
            var now = Timestamps.utcNow();
            var updated = user.withChanges(
                newDisplayName,
                newRole,
                newActive,
                newScope,
                now
            );
            repository.updateUser(updated);
            long eventId = repository.insertPlatformAuditEvent(
                actor.username(),
                actor.role(),
                "user_updated",
                "user",
                updated.userId(),
                mapOf("username", updated.username(), "changes", changes),
                requestId,
                now
            );
            var data = userToDict(updated);
            data.put("user", userToDict(updated));
            data.put("audit_event_id", eventId);
            data.put("idempotent", false);
            return data;
        });
    }

    // ------------------------------------------------------------------ tokens

    public Map<String, Object> listTokens(String userId) {
        findUser(userId);
        var items = repository
            .listTokens(userId)
            .stream()
            .map(UserService::tokenToDict)
            .toList();
        var result = new LinkedHashMap<String, Object>();
        result.put("user_id", userId);
        result.put("items", items);
        result.put("tokens", items);
        result.put("total", items.size());
        return result;
    }

    public Map<String, Object> createToken(
        String userId,
        TokenCreate request,
        Principal actor,
        String requestId
    ) {
        return database.inTransaction(() -> {
            var user = findUser(userId);
            if (!user.active()) {
                throw new ApiError(
                    ErrorCode.CONFLICT,
                    "Cannot create a token for an inactive user"
                );
            }
            var label = request.label().strip();
            if (label.isEmpty()) {
                throw new ApiError(
                    ErrorCode.VALIDATION_ERROR,
                    "label must not be empty"
                );
            }
            var now = Timestamps.utcNow();
            if (request.expiresAt() != null
                && !request.expiresAt().isAfter(now)) {
                throw new ApiError(
                    ErrorCode.VALIDATION_ERROR,
                    "expires_at must be in the future"
                );
            }
            var plaintext = generateToken();
            var token = new UserTokenRecord(
                0,
                "tok-" + randomHex(8).toLowerCase(),
                user.userId(),
                label,
                hashToken(plaintext),
                plaintext.substring(
                    0,
                    TOKEN_PREFIX.length() + 8
                ),
                now,
                request.expiresAt(),
                null,
                null
            );
            repository.insertToken(token);
            var inserted = repository
                .findTokenForUser(user.userId(), token.tokenId())
                .orElseThrow(() -> new IllegalStateException("Token insert failed"));
            long eventId = repository.insertPlatformAuditEvent(
                actor.username(),
                actor.role(),
                "token_created",
                "user_token",
                inserted.tokenId(),
                mapOf(
                    "user_id",
                    user.userId(),
                    "username",
                    user.username(),
                    "label",
                    inserted.label(),
                    "token_prefix",
                    inserted.tokenPrefix(),
                    "expires_at",
                    Timestamps.isoformatZ(inserted.expiresAt())
                ),
                requestId,
                now
            );
            var data = tokenToDict(inserted);
            data.put("token", plaintext);
            data.put("token_type", "Bearer");
            data.put("user", userToDict(user));
            data.put("audit_event_id", eventId);
            data.put("idempotent", false);
            data.put(
                "warning",
                "Store this token securely; it will not be shown again."
            );
            return data;
        });
    }

    public Map<String, Object> revokeToken(
        String userId,
        String tokenId,
        Principal actor,
        String requestId
    ) {
        return database.inTransaction(() -> {
            var user = findUser(userId);
            var token = repository
                .findTokenForUser(user.userId(), tokenId)
                .orElseThrow(() -> new ApiError(
                    ErrorCode.NOT_FOUND,
                    "Token not found: " + tokenId
                ));
            if (token.revokedAt() != null) {
                var data = tokenToDict(token);
                data.put("revoked", true);
                data.put("idempotent", true);
                return data;
            }
            var now = Timestamps.utcNow();
            var revoked = token.withRevoked(now);
            repository.updateToken(revoked);
            long eventId = repository.insertPlatformAuditEvent(
                actor.username(),
                actor.role(),
                "token_revoked",
                "user_token",
                revoked.tokenId(),
                mapOf(
                    "user_id",
                    user.userId(),
                    "username",
                    user.username(),
                    "label",
                    revoked.label()
                ),
                requestId,
                now
            );
            var data = tokenToDict(revoked);
            data.put("revoked", true);
            data.put("audit_event_id", eventId);
            data.put("idempotent", false);
            return data;
        });
    }

    public Optional<Principal> authenticateToken(String token) {
        if (token == null
            || token.isEmpty()
            || token.length() > MAX_TOKEN_LENGTH) {
            return Optional.empty();
        }
        return database.inTransaction(() -> {
            var tokenRow = repository.findTokenByHash(hashToken(token));
            if (tokenRow.isEmpty() || tokenRow.get().revokedAt() != null) {
                return Optional.<Principal>empty();
            }
            var now = Timestamps.utcNow();
            if (tokenRow.get().expiresAt() != null
                && !tokenRow.get().expiresAt().isAfter(now)) {
                return Optional.<Principal>empty();
            }
            var user = repository.findUserById(tokenRow.get().userId());
            if (user.isEmpty() || !user.get().active()) {
                return Optional.<Principal>empty();
            }
            repository.updateToken(tokenRow.get().withLastUsed(now));
            return Optional.of(
                new Principal(
                    user.get().username(),
                    user.get().role(),
                    "user_token",
                    user.get().userId(),
                    tokenRow.get().tokenId(),
                    user.get().displayName(),
                    user.get().machineScope()
                )
            );
        });
    }

    // ------------------------------------------------------------------ admin sessions

    public record LoginResult(
        Principal principal,
        String sessionToken,
        Instant expiresAt,
        String sessionId,
        long auditEventId
    ) {}

    public LoginResult loginAdmin(
        String username,
        String password,
        String requiredUsername,
        int ttlSeconds,
        String requestId
    ) {
        var cleanUsername = username == null
            ? ""
            : username.strip().toLowerCase();
        var expectedUsername = requiredUsername == null
            ? ""
            : requiredUsername.strip().toLowerCase();
        var genericError = new ApiError(
            ErrorCode.UNAUTHENTICATED,
            "Invalid administrator username or password"
        );
        if (cleanUsername.isEmpty() || !cleanUsername.equals(expectedUsername)) {
            throw genericError;
        }
        return database.inTransaction(() -> {
            var found = repository.findUserByUsername(cleanUsername);
            if (
                found.isEmpty()
                    || !found.get().active()
                    || !found.get().role().equals("admin")
                    || !PasswordHasher.verifyPassword(
                        password,
                        found.get().passwordHash()
                    )
            ) {
                throw genericError;
            }
            var user = found.get();
            var now = Timestamps.utcNow();
            var expiresAt = now.plusSeconds(Math.max(60, ttlSeconds));
            var plaintext = generateSessionToken();
            var session = new UserSessionRecord(
                0,
                "ses-" + randomHex(10).toLowerCase(),
                user.userId(),
                hashToken(plaintext),
                now,
                expiresAt,
                null
            );
            repository.insertSession(session);
            long eventId = repository.insertPlatformAuditEvent(
                user.username(),
                user.role(),
                "admin_login",
                "admin_session",
                session.sessionId(),
                mapOf(
                    "username",
                    user.username(),
                    "expires_at",
                    Timestamps.isoformatZ(expiresAt)
                ),
                requestId,
                now
            );
            return new LoginResult(
                new Principal(
                    user.username(),
                    user.role(),
                    "admin_session",
                    user.userId(),
                    null,
                    user.displayName(),
                    user.machineScope()
                ),
                plaintext,
                expiresAt,
                session.sessionId(),
                eventId
            );
        });
    }

    public Optional<Principal> authenticateSession(
        String sessionToken,
        String requiredUsername
    ) {
        if (
            sessionToken == null
                || sessionToken.isEmpty()
                || sessionToken.length() > MAX_SESSION_LENGTH
        ) {
            return Optional.empty();
        }
        return database.inTransaction(() -> {
            var session = repository.findSessionByHash(
                hashToken(sessionToken)
            );
            if (session.isEmpty() || session.get().revokedAt() != null) {
                return Optional.<Principal>empty();
            }
            var now = Timestamps.utcNow();
            if (!session.get().expiresAt().isAfter(now)) {
                return Optional.<Principal>empty();
            }
            var user = repository.findUserById(session.get().userId());
            var expectedUsername = requiredUsername == null
                ? ""
                : requiredUsername.strip().toLowerCase();
            if (
                user.isEmpty()
                    || !user.get().active()
                    || !user.get().role().equals("admin")
                    || !user.get().username().equals(expectedUsername)
            ) {
                return Optional.<Principal>empty();
            }
            return Optional.of(
                new Principal(
                    user.get().username(),
                    user.get().role(),
                    "admin_session",
                    user.get().userId(),
                    null,
                    user.get().displayName(),
                    user.get().machineScope()
                )
            );
        });
    }

    public boolean revokeSession(String sessionToken, String requestId) {
        if (
            sessionToken == null
                || sessionToken.isEmpty()
                || sessionToken.length() > MAX_SESSION_LENGTH
        ) {
            return false;
        }
        return database.inTransaction(() -> {
            var session = repository.findSessionByHash(
                hashToken(sessionToken)
            );
            if (session.isEmpty() || session.get().revokedAt() != null) {
                return false;
            }
            var now = Timestamps.utcNow();
            repository.revokeSession(session.get().sessionId(), now);
            var user = repository.findUserById(session.get().userId());
            var username = user.map(UserRecord::username).orElse("unknown");
            var role = user.map(UserRecord::role).orElse("unknown");
            repository.insertPlatformAuditEvent(
                username,
                role,
                "admin_logout",
                "admin_session",
                session.get().sessionId(),
                mapOf(
                    "username",
                    user.map(UserRecord::username).orElse(null)
                ),
                requestId,
                now
            );
            return true;
        });
    }

    public Map<String, Object> ensureAdminAccount(
        String username,
        String passwordHash,
        String displayName
    ) {
        return database.inTransaction(() -> {
            var cleanUsername = validateUsername(username);
            try {
                PasswordHasher.validatePasswordHash(passwordHash);
            } catch (IllegalArgumentException exception) {
                throw new IllegalArgumentException(
                    "admin password hash must be a valid scrypt hash",
                    exception
                );
            }
            var cleanDisplay = displayName == null
                || displayName.strip().isEmpty()
                ? "Administrator"
                : displayName.strip();
            var now = Timestamps.utcNow();
            var existing = repository.findUserByUsername(cleanUsername);
            boolean created = false;
            boolean changed = false;
            String previousHash = null;
            UserRecord user;
            if (existing.isEmpty()) {
                user = new UserRecord(
                    0,
                    "USR-" + randomHex(5).toUpperCase(),
                    cleanUsername,
                    cleanDisplay.length() > 256
                        ? cleanDisplay.substring(0, 256)
                        : cleanDisplay,
                    "admin",
                    true,
                    List.of(),
                    passwordHash,
                    now,
                    now
                );
                repository.insertUser(user);
                user = repository
                    .findUserByUsername(cleanUsername)
                    .orElseThrow(() -> new IllegalStateException("Admin insert failed"));
                created = true;
                changed = true;
            } else {
                var previous = existing.get();
                previousHash = previous.passwordHash();
                var newRole = previous.role();
                boolean newActive = previous.active();
                var newHash = previousHash;
                if (!java.util.Objects.equals(previousHash, passwordHash)) {
                    newHash = passwordHash;
                    changed = true;
                }
                if (!"admin".equals(previous.role())) {
                    newRole = "admin";
                    changed = true;
                }
                if (!previous.active()) {
                    newActive = true;
                    changed = true;
                }
                if (changed) {
                    user = previous.withAdminBootstrap(
                        newRole,
                        newActive,
                        newHash,
                        now
                    );
                    repository.updateUser(user);
                    if (!java.util.Objects.equals(previousHash, passwordHash)) {
                        repository.revokeActiveSessionsForUser(
                            user.userId(),
                            now
                        );
                    }
                } else {
                    user = previous;
                }
            }
            if (changed) {
                repository.insertPlatformAuditEvent(
                    cleanUsername,
                    "admin",
                    created ? "admin_bootstrapped" : "admin_credentials_synced",
                    "user",
                    user.userId(),
                    mapOf("username", cleanUsername),
                    null,
                    now
                );
            }
            return userToDict(user);
        });
    }

    // ------------------------------------------------------------------ platform audit

    public Map<String, Object> listPlatformEvents(
        String actor,
        String action,
        String resourceType,
        String resourceId,
        Instant fromTime,
        Instant toTime,
        int limit,
        int offset
    ) {
        int cappedLimit = Math.max(1, Math.min(limit, 500));
        int cappedOffset = Math.max(0, offset);
        var items = repository
            .listPlatformAuditEvents(
                actor,
                action,
                resourceType,
                resourceId,
                fromTime,
                toTime,
                cappedLimit,
                cappedOffset
            )
            .stream()
            .map(UserService::platformEventToDict)
            .toList();
        long total = repository.countPlatformAuditEvents(
            actor,
            action,
            resourceType,
            resourceId,
            fromTime,
            toTime
        );
        var result = new LinkedHashMap<String, Object>();
        result.put("items", items);
        result.put("events", items);
        result.put("total", total);
        result.put("limit", cappedLimit);
        result.put("offset", cappedOffset);
        return result;
    }

    private UserRecord findUser(String userId) {
        return repository
            .findUserById(userId)
            .orElseThrow(() -> new ApiError(
                ErrorCode.NOT_FOUND,
                "User not found: " + userId
            ));
    }

    private static String validateUsername(String value) {
        var text = value == null ? "" : value.strip().toLowerCase();
        if (!USERNAME_RE.matcher(text).matches()) {
            throw new ApiError(
                ErrorCode.VALIDATION_ERROR,
                "username must match ^[a-z][a-z0-9_.-]{1,31}$"
            );
        }
        return text;
    }

    private static String normalizeRole(String role) {
        var text = role == null ? "" : role.strip().toLowerCase();
        if (!ROLES.contains(text)) {
            throw new ApiError(
                ErrorCode.VALIDATION_ERROR,
                "role must be one of " + ROLES
            );
        }
        return text;
    }

    private static List<String> normalizeMachineScope(List<String> scope) {
        if (scope == null) {
            return List.of();
        }
        var result = new ArrayList<String>();
        for (var item : scope) {
            if (item == null) {
                throw new ApiError(
                    ErrorCode.VALIDATION_ERROR,
                    "machine_scope entries must match ^[a-z0-9][a-z0-9_.-]{0,63}$"
                );
            }
            var value = item.strip().toLowerCase();
            if (!MACHINE_ID_RE.matcher(value).matches()) {
                throw new ApiError(
                    ErrorCode.VALIDATION_ERROR,
                    "machine_scope entries must match ^[a-z0-9][a-z0-9_.-]{0,63}$"
                );
            }
            if (!result.contains(value)) {
                result.add(value);
            }
        }
        if (result.size() > 64) {
            throw new ApiError(
                ErrorCode.VALIDATION_ERROR,
                "machine_scope may contain at most 64 entries"
            );
        }
        return List.copyOf(result);
    }

    private static String generateToken() {
        var bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return TOKEN_PREFIX
            + Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String generateSessionToken() {
        var bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return SESSION_PREFIX
            + Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String hashToken(String token) {
        try {
            var digest = MessageDigest.getInstance("SHA-256")
                .digest(token.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is not available", exception);
        }
    }

    private static String randomHex(int bytes) {
        var buffer = new byte[bytes];
        RANDOM.nextBytes(buffer);
        return HexFormat.of().formatHex(buffer);
    }

    private static Map<String, Object> mapOf(Object... pairs) {
        var map = new LinkedHashMap<String, Object>();
        for (int index = 0; index < pairs.length; index += 2) {
            map.put(String.valueOf(pairs[index]), pairs[index + 1]);
        }
        return map;
    }
}
