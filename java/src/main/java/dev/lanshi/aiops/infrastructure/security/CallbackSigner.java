package dev.lanshi.aiops.infrastructure.security;

import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.HexFormat;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * notification-hub style HMAC-SHA256 callback signing and verification.
 */
public final class CallbackSigner {

    private static final int DEFAULT_TOLERANCE_SECONDS = 300;
    private static final String HMAC_ALGORITHM = "HmacSHA256";

    private CallbackSigner() {}

    public record VerificationResult(boolean ok, String errorCode, String message) {

        public static VerificationResult success() {
            return new VerificationResult(true, null, null);
        }

        public static VerificationResult failure(String errorCode, String message) {
            return new VerificationResult(false, errorCode, message);
        }
    }

    public static String signCallback(String secret, String timestamp, byte[] rawBody) {
        var message = timestamp.getBytes(StandardCharsets.UTF_8);
        var body = rawBody == null ? new byte[0] : rawBody;
        try {
            var mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), HMAC_ALGORITHM));
            mac.update(message);
            mac.update((byte) '.');
            mac.update(body);
            return HexFormat.of().formatHex(mac.doFinal());
        } catch (NoSuchAlgorithmException | InvalidKeyException exception) {
            throw new IllegalStateException("HMAC-SHA256 is not available", exception);
        }
    }

    public static VerificationResult verifyCallbackSignature(
        String secret,
        String timestamp,
        byte[] rawBody,
        String signature
    ) {
        return verifyCallbackSignature(
            secret,
            timestamp,
            rawBody,
            signature,
            DEFAULT_TOLERANCE_SECONDS,
            null
        );
    }

    public static VerificationResult verifyCallbackSignature(
        String secret,
        String timestamp,
        byte[] rawBody,
        String signature,
        int toleranceSeconds,
        Instant now
    ) {
        if (secret == null || secret.isEmpty()) {
            return VerificationResult.failure(
                "CALLBACK_NOT_CONFIGURED",
                "Callback secret is not configured"
            );
        }
        if (timestamp == null || timestamp.isEmpty()) {
            return VerificationResult.failure(
                "CALLBACK_TIMESTAMP_INVALID",
                "Missing callback timestamp"
            );
        }
        long timestampValue;
        try {
            timestampValue = Long.parseLong(timestamp.trim());
        } catch (NumberFormatException exception) {
            return VerificationResult.failure(
                "CALLBACK_TIMESTAMP_INVALID",
                "Invalid callback timestamp"
            );
        }
        var current = now == null ? Instant.now() : now;
        if (Math.abs(current.getEpochSecond() - timestampValue) > toleranceSeconds) {
            return VerificationResult.failure(
                "CALLBACK_TIMESTAMP_INVALID",
                "Callback timestamp outside allowed window"
            );
        }
        if (signature == null || signature.isEmpty()) {
            return VerificationResult.failure(
                "CALLBACK_SIGNATURE_INVALID",
                "Missing callback signature"
            );
        }
        var provided = signature.trim();
        if (provided.toLowerCase().startsWith("sha256=")) {
            provided = provided.substring(7);
        }
        var expected = signCallback(secret, timestamp.trim(), rawBody);
        if (!constantTimeEqual(provided.toLowerCase(), expected)) {
            return VerificationResult.failure(
                "CALLBACK_SIGNATURE_INVALID",
                "Callback signature verification failed"
            );
        }
        return VerificationResult.success();
    }

    public static boolean constantTimeEqual(String left, String right) {
        if (left == null || right == null || left.isEmpty() || right.isEmpty()) {
            return false;
        }
        return MessageDigest.isEqual(
            left.getBytes(StandardCharsets.UTF_8),
            right.getBytes(StandardCharsets.UTF_8)
        );
    }
}
