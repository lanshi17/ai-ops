package dev.lanshi.aiops.infrastructure.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.LinkedHashMap;
import java.util.List;
import org.junit.jupiter.api.Test;

class RedactorTest {

    @Test
    void redactsBearerKeyValueTokensAndHexSecrets() {
        assertThat(Redactor.redactText(
            "Authorization: Bearer abcdef1234 token=supersecret"
        )).isEqualTo("Authorization: [REDACTED] [REDACTED] token=[REDACTED]");
        assertThat(Redactor.redactText("key=" + "a".repeat(32)))
            .isEqualTo("key=[REDACTED_HEX]");
        assertThat(Redactor.redactText("sk-abcdefgh1234"))
            .isEqualTo("[REDACTED]");
    }

    @Test
    void truncatesToMaximumLengthWithSuffix() {
        assertThat(Redactor.redactText("abcdefghijklmnopqrstuvwxyz", 20))
            .isEqualTo("abcdef...[TRUNCATED]");
        assertThat(Redactor.redactText(null)).isEmpty();
    }

    @Test
    void redactsDataRecursivelyAndCapsItemsAndDepth() {
        var nested = new LinkedHashMap<String, Object>();
        nested.put("token", "abc");
        nested.put("items", List.of(1, 2, 3));
        nested.put("nest", new LinkedHashMap<>(java.util.Map.of("password", "x")));
        assertThat(Redactor.redactData(nested, 6, 8, 2)).isEqualTo(
            new LinkedHashMap<String, Object>() {{
                put("token", "[REDACTED]");
                put("items", List.of(1, 2, "[TRUNCATED]"));
                put("_truncated", true);
            }}
        );
        assertThat(Redactor.redactData("x", 4096, 0, 200)).isEqualTo("x");
        assertThat(Redactor.redactData(
            java.util.Map.of("a", java.util.Map.of("b", "value")),
            4096,
            0,
            200
        )).isEqualTo(java.util.Map.of("a", "[TRUNCATED_DEPTH]"));
    }
}
