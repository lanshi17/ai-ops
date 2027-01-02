package dev.lanshi.aiops.infrastructure.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import org.junit.jupiter.api.Test;

class CallbackSignerTest {

    private static final String SECRET = "local-test-callback-secret";
    private static final byte[] BODY = "{\"decision\":\"approve\"}".getBytes(
        StandardCharsets.UTF_8
    );
    private static final Instant NOW = Instant.parse("2026-12-21T08:30:15Z");

    @Test
    void signsAndVerifiesWithOptionalPrefixAndCaseInsensitiveHex() {
        var timestamp = Long.toString(NOW.getEpochSecond());
        var signature = CallbackSigner.signCallback(SECRET, timestamp, BODY);
        assertThat(CallbackSigner.verifyCallbackSignature(
            SECRET, timestamp, BODY, signature, 300, NOW
        ).ok()).isTrue();
        assertThat(CallbackSigner.verifyCallbackSignature(
            SECRET, " " + timestamp + " ", BODY, "sha256=" + signature.toUpperCase(), 300, NOW
        ).ok()).isTrue();
    }

    @Test
    void rejectsMissingConfigurationTimestampAndSignature() {
        var timestamp = Long.toString(NOW.getEpochSecond());
        var signature = CallbackSigner.signCallback(SECRET, timestamp, BODY);
        assertThat(CallbackSigner.verifyCallbackSignature(
            null, timestamp, BODY, signature, 300, NOW
        )).isEqualTo(new CallbackSigner.VerificationResult(
            false, "CALLBACK_NOT_CONFIGURED", "Callback secret is not configured"
        ));
        assertThat(CallbackSigner.verifyCallbackSignature(
            SECRET, null, BODY, signature, 300, NOW
        ).errorCode()).isEqualTo("CALLBACK_TIMESTAMP_INVALID");
        assertThat(CallbackSigner.verifyCallbackSignature(
            SECRET, "not-a-timestamp", BODY, signature, 300, NOW
        ).message()).isEqualTo("Invalid callback timestamp");
        assertThat(CallbackSigner.verifyCallbackSignature(
            SECRET, timestamp, BODY, null, 300, NOW
        ).message()).isEqualTo("Missing callback signature");
    }

    @Test
    void rejectsTimestampOutsideWindowAndTamperedBody() {
        var timestamp = Long.toString(NOW.getEpochSecond() - 301);
        var signature = CallbackSigner.signCallback(SECRET, timestamp, BODY);
        assertThat(CallbackSigner.verifyCallbackSignature(
            SECRET, timestamp, BODY, signature, 300, NOW
        ).message()).isEqualTo("Callback timestamp outside allowed window");

        var currentTimestamp = Long.toString(NOW.getEpochSecond());
        var currentSignature = CallbackSigner.signCallback(SECRET, currentTimestamp, BODY);
        assertThat(CallbackSigner.verifyCallbackSignature(
            SECRET,
            currentTimestamp,
            "tampered".getBytes(StandardCharsets.UTF_8),
            currentSignature,
            300,
            NOW
        ).message()).isEqualTo("Callback signature verification failed");
        assertThat(CallbackSigner.constantTimeEqual("", "x")).isFalse();
        assertThat(CallbackSigner.constantTimeEqual(null, "x")).isFalse();
    }
}
