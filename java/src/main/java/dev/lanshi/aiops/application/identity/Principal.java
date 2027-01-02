package dev.lanshi.aiops.application.identity;

import java.util.List;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Authenticated caller identity.
 */
public record Principal(
    String username,
    String role,
    String authMethod,
    String userId,
    String tokenId,
    String displayName,
    List<String> machineScope
) {

    private static final Map<String, Integer> ROLE_LEVEL = Map.of(
        "viewer",
        1,
        "operator",
        2,
        "admin",
        3
    );

    public Principal {
        machineScope = machineScope == null ? List.of() : List.copyOf(machineScope);
    }

    public boolean hasRole(String minimum) {
        return ROLE_LEVEL.getOrDefault(role, 0)
            >= ROLE_LEVEL.getOrDefault(minimum, Integer.MAX_VALUE);
    }

    public Map<String, Object> toDict() {
        var map = new LinkedHashMap<String, Object>();
        map.put("username", username);
        map.put("role", role);
        map.put("auth_method", authMethod);
        map.put("user_id", userId);
        map.put("token_id", tokenId);
        map.put("display_name", displayName == null ? username : displayName);
        map.put("machine_scope", List.copyOf(machineScope));
        return map;
    }
}
