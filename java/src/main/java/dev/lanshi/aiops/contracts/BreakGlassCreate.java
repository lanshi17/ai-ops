package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.time.Instant;

/**
 * Request model for opening a break-glass window.
 */
public record BreakGlassCreate(
    @JsonProperty("machine_id") String machineId,
    @JsonProperty("action") String action,
    @JsonProperty("justification") String justification,
    @JsonProperty("expires_at") Instant expiresAt
) {

    public BreakGlassCreate {
        machineId = ContractChecks.optionalTrimmedOrNull(
            machineId,
            "machine_id",
            64
        );
        action = ContractChecks.optionalTrimmedOrNull(action, "action", 128);
        justification = ContractChecks.requiredTrimmed(
            justification,
            "justification",
            2000
        );
        if (expiresAt == null) {
            throw new ValidationException("expires_at", "Field required", "missing");
        }
    }
}
