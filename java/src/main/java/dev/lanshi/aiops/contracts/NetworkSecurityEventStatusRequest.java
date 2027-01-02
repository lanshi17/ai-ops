package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.Set;

/**
 * Request model for updating a network security event status.
 */
public record NetworkSecurityEventStatusRequest(
    @JsonProperty("status") String status,
    @JsonProperty("note") String note
) {

    private static final Set<String> STATUSES = Set.of(
        "acknowledged",
        "mitigated",
        "closed",
        "false_positive"
    );

    public NetworkSecurityEventStatusRequest {
        status = ContractChecks.requiredTrimmed(status, "status", 32).toLowerCase();
        if (!STATUSES.contains(status)) {
            throw new ValidationException(
                "status",
                "status must be one of acknowledged, mitigated, closed, false_positive",
                "value_error"
            );
        }
        note = ContractChecks.optionalTrimmedOrNull(note, "note", 1000);
    }
}
