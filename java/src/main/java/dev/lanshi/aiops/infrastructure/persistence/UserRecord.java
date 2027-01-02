package dev.lanshi.aiops.infrastructure.persistence;

import java.time.Instant;
import java.util.List;

/**
 * Persistence snapshot of a platform user row.
 */
public record UserRecord(
    long id,
    String userId,
    String username,
    String displayName,
    String role,
    boolean active,
    List<String> machineScope,
    String passwordHash,
    Instant createdAt,
    Instant updatedAt
) {

    public UserRecord {
        machineScope = machineScope == null ? List.of() : List.copyOf(machineScope);
    }

    public UserRecord withChanges(
        String newDisplayName,
        String newRole,
        boolean newActive,
        List<String> newScope,
        Instant now
    ) {
        return new UserRecord(
            id,
            userId,
            username,
            newDisplayName,
            newRole,
            newActive,
            newScope,
            passwordHash,
            createdAt,
            now
        );
    }

    public UserRecord withAdminBootstrap(
        String newRole,
        boolean newActive,
        String newPasswordHash,
        Instant now
    ) {
        return new UserRecord(
            id,
            userId,
            username,
            displayName,
            newRole,
            newActive,
            machineScope,
            newPasswordHash,
            createdAt,
            now
        );
    }
}
