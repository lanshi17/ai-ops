package dev.lanshi.aiops.infrastructure.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class PasswordHasherTest {

    private static final String PASSWORD = "correct horse battery staple";
    private static final String PYTHON_VECTOR =
        "scrypt$16384$8$1$MDEyMzQ1Njc4OWFiY2RlZg$"
            + "tjK03tRvEjqCcPwmgtddMkgjlXrk8U_b9rIvfeBMKCcxlckVogBtTKwjk3CpCcSQhX0X2CBkh7x8-hWN0EaASQ";

    @Test
    void matchesPythonScryptVectorAndVerify() {
        assertThat(
            PasswordHasher.hashPassword(
                PASSWORD,
                "0123456789abcdef".getBytes(StandardCharsets.UTF_8)
            )
        ).isEqualTo(PYTHON_VECTOR);
        assertThat(PasswordHasher.verifyPassword(PASSWORD, PYTHON_VECTOR)).isTrue();
        assertThat(PasswordHasher.verifyPassword("wrong-password", PYTHON_VECTOR))
            .isFalse();
    }

    @Test
    void rejectsInvalidHashesAndPasswords() {
        PasswordHasher.validatePasswordHash(PYTHON_VECTOR);
        assertThatThrownBy(() ->
            PasswordHasher.validatePasswordHash("scrypt$invalid")
        ).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() ->
            PasswordHasher.validatePasswordHash(null)
        ).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() ->
            PasswordHasher.hashPassword("", new byte[16])
        ).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() ->
            PasswordHasher.hashPassword("x", new byte[8])
        ).isInstanceOf(IllegalArgumentException.class);
        assertThat(PasswordHasher.verifyPassword("anything", "not-a-hash")).isFalse();
        assertThat(PasswordHasher.verifyPassword("anything", null)).isFalse();
    }
}
