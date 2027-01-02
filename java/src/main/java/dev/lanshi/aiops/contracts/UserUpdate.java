package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.List;
import java.util.Set;

/**
 * Request model for updating a platform user.
 */
public record UserUpdate(
    @JsonProperty("display_name") String displayName,
    @JsonProperty("role") String role,
    @JsonProperty("active") Boolean active,
    @JsonProperty("machine_scope") List<String> machineScope
) {

    private static final Set<String> ROLES = Set.of("viewer", "operator", "admin");

    public UserUpdate {
        displayName = ContractChecks.optionalTrimmed(
            displayName,
            "display_name",
            256
        );
        if (role != null && !ROLES.contains(role)) {
            throw new ValidationException(
                "role",
                "Input should be 'viewer', 'operator' or 'admin'",
                "literal_error"
            );
        }
        machineScope = ContractChecks.copyStringListOrNull(machineScope);
        if (machineScope != null && machineScope.size() > 64) {
            throw new ValidationException(
                "machine_scope",
                "List should have at most 64 items",
                "too_long"
            );
        }
    }
}
