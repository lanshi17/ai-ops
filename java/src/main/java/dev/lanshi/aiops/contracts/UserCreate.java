package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.List;
import java.util.Set;

/**
 * Request model for creating a platform user.
 */
public record UserCreate(
    @JsonProperty("username") String username,
    @JsonProperty("display_name") String displayName,
    @JsonProperty("role") String role,
    @JsonProperty("active") Boolean active,
    @JsonProperty("machine_scope") List<String> machineScope
) {

    private static final Set<String> ROLES = Set.of("viewer", "operator", "admin");

    public UserCreate {
        username = ContractChecks.requiredTrimmedMin(
            username,
            "username",
            2,
            32
        ).toLowerCase();
        displayName = ContractChecks.optionalTrimmed(
            displayName,
            "display_name",
            256
        );
        role = ContractChecks.literal(
            role,
            "role",
            ROLES,
            "viewer",
            "Input should be 'viewer', 'operator' or 'admin'"
        );
        active = active == null ? Boolean.TRUE : active;
        machineScope = machineScope == null
            ? List.of()
            : List.copyOf(machineScope);
        if (machineScope.size() > 64) {
            throw new ValidationException(
                "machine_scope",
                "List should have at most 64 items",
                "too_long"
            );
        }
    }
}
