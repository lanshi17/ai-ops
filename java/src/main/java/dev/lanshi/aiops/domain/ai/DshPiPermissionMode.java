package dev.lanshi.aiops.domain.ai;

import java.util.Objects;

/**
 * dsh-pi permission modes.
 */
public enum DshPiPermissionMode {
    READ_ONLY("read-only"),
    WORKSPACE_WRITE("workspace-write"),
    DANGER_FULL_ACCESS("danger-full-access");

    public static final DshPiPermissionMode DEFAULT = WORKSPACE_WRITE;

    private final String wireValue;

    DshPiPermissionMode(String wireValue) {
        this.wireValue = wireValue;
    }

    public String wireValue() {
        return wireValue;
    }

    public static DshPiPermissionMode normalize(Object value) {
        return normalize(value, DEFAULT);
    }

    public static DshPiPermissionMode normalize(Object value, DshPiPermissionMode fallback) {
        Objects.requireNonNull(fallback, "fallback");
        if (value != null) {
            var text = value.toString().trim();
            for (var mode : values()) {
                if (mode.wireValue.equals(text)) {
                    return mode;
                }
            }
        }
        return fallback;
    }
}
