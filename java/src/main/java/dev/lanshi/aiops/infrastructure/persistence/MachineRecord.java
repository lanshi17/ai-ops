package dev.lanshi.aiops.infrastructure.persistence;

import java.time.Instant;
import java.util.List;

/**
 * Persistence snapshot of a registered machine row.
 */
public record MachineRecord(
    long id,
    String machineId,
    String name,
    String address,
    String transport,
    String environment,
    List<String> tags,
    List<String> aliases,
    boolean enabled,
    String description,
    String sshUser,
    Integer sshPort,
    String sshKeyEnv,
    String manifestPath,
    String registeredVia,
    Instant createdAt,
    Instant updatedAt,
    Instant lastSeenAt
) {

    public MachineRecord {
        tags = tags == null ? List.of() : List.copyOf(tags);
        aliases = aliases == null ? List.of() : List.copyOf(aliases);
    }
}
