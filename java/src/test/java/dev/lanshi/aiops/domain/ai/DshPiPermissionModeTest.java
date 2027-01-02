package dev.lanshi.aiops.domain.ai;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class DshPiPermissionModeTest {

    @Test
    void normalizesKnownModesAndFallsBackToWorkspaceWrite() {
        assertThat(DshPiPermissionMode.normalize("read-only"))
            .isEqualTo(DshPiPermissionMode.READ_ONLY);
        assertThat(DshPiPermissionMode.normalize("  danger-full-access "))
            .isEqualTo(DshPiPermissionMode.DANGER_FULL_ACCESS);
        assertThat(DshPiPermissionMode.normalize("workspace-write"))
            .isEqualTo(DshPiPermissionMode.WORKSPACE_WRITE);
        assertThat(DshPiPermissionMode.normalize(null))
            .isEqualTo(DshPiPermissionMode.WORKSPACE_WRITE);
        assertThat(DshPiPermissionMode.normalize(""))
            .isEqualTo(DshPiPermissionMode.WORKSPACE_WRITE);
        assertThat(DshPiPermissionMode.normalize("unknown"))
            .isEqualTo(DshPiPermissionMode.WORKSPACE_WRITE);
    }

    @Test
    void honorsExplicitFallbackMode() {
        assertThat(DshPiPermissionMode.normalize("invalid", DshPiPermissionMode.READ_ONLY))
            .isEqualTo(DshPiPermissionMode.READ_ONLY);
    }
}
