package dev.lanshi.aiops.application.identity;

import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import java.util.List;
import java.util.Map;

/**
 * Role checks and machine-scope derivation for authorization decisions.
 */
public final class RolePolicy {

    private RolePolicy() {}

    public static void requireRole(Principal principal, String minimum) {
        if (!principal.hasRole(minimum)) {
            throw new ApiError(
                ErrorCode.FORBIDDEN,
                "Role " + principal.role()
                    + " cannot perform an operation requiring " + minimum,
                Map.of(
                    "required_role",
                    minimum,
                    "actual_role",
                    principal.role()
                )
            );
        }
    }

    public static List<String> machineScope(Principal principal) {
        if ("admin".equals(principal.role())
            || "service_token".equals(principal.authMethod())) {
            return null;
        }
        if (principal.machineScope().isEmpty()) {
            return null;
        }
        return List.copyOf(principal.machineScope());
    }

    public static void requireMachineAccess(
        Principal principal,
        String machineId
    ) {
        var scope = machineScope(principal);
        if (scope != null && !scope.contains(machineId)) {
            throw new ApiError(
                ErrorCode.FORBIDDEN,
                "Machine is outside the user's machine scope",
                Map.of("machine_id", machineId)
            );
        }
    }
}
