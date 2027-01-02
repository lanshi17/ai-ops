package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.time.Instant;
import java.util.Set;

/**
 * Request model for declaring a secret reference.
 */
public record SecretReferenceCreate(
    @JsonProperty("name") String name,
    @JsonProperty("backend") String backend,
    @JsonProperty("owner") String owner,
    @JsonProperty("description") String description,
    @JsonProperty("expires_at") Instant expiresAt,
    @JsonProperty("rotation_due_at") Instant rotationDueAt,
    @JsonProperty("active") Boolean active
) {

    private static final Set<String> BACKENDS = Set.of(
        "env",
        "vault",
        "kms",
        "sops",
        "file"
    );

    public SecretReferenceCreate {
        name = ContractChecks.requiredTrimmed(name, "name", 256);
        backend = ContractChecks.literal(
            backend,
            "backend",
            BACKENDS,
            "env",
            "Input should be 'env', 'vault', 'kms', 'sops' or 'file'"
        );
        owner = ContractChecks.optionalTrimmedOrNull(owner, "owner", 128);
        description = ContractChecks.optionalTrimmedOrNull(
            description,
            "description",
            2000
        );
        active = active == null ? Boolean.TRUE : active;
    }
}
