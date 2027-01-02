package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Request model for changing the dsh-pi permission mode.
 */
public record DshPiPermissionModeRequest(
    @JsonProperty("permission_mode") String permissionMode
) {

    public DshPiPermissionModeRequest {
        permissionMode = ContractChecks.permissionMode(permissionMode);
    }
}
