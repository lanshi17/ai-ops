package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.time.Instant;

/**
 * Request model for issuing an API token.
 */
public record TokenCreate(
    @JsonProperty("label") String label,
    @JsonProperty("expires_at") Instant expiresAt
) {

    public TokenCreate {
        label = ContractChecks.requiredTrimmed(label, "label", 128);
    }
}
