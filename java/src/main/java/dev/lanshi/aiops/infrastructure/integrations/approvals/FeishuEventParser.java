package dev.lanshi.aiops.infrastructure.integrations.approvals;

import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import dev.lanshi.aiops.infrastructure.security.CallbackSigner;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import tools.jackson.databind.json.JsonMapper;

/**
 * Verifies, decrypts and normalizes inbound Feishu app bot events.
 */
public final class FeishuEventParser {

    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );

    public record Headers(
        String timestamp,
        String nonce,
        String signature
    ) {}

    private FeishuEventParser() {}

    public static FeishuEvent parse(
        byte[] rawBody,
        Headers headers,
        Settings settings
    ) {
        var raw = rawBody == null ? new byte[0] : rawBody;
        var verificationToken =
            settings.feishuEventVerificationToken();
        if (
            verificationToken == null
                || verificationToken.isEmpty()
        ) {
            throw new FeishuNotConfiguredException(
                "Feishu event verification token is not configured"
            );
        }
        var encryptKey = settings.feishuEventEncryptKey();
        var hasEncryptKey =
            encryptKey != null && !encryptKey.isEmpty();
        var hasSignature = header(headers, HeaderKind.SIGNATURE)
            .isEmpty() == false;
        if (hasEncryptKey && hasSignature) {
            verifySignature(raw, headers, encryptKey);
        }
        var payload = parseObject(raw, "Feishu event body is not valid JSON");
        var encryptedPayload = payload.containsKey("encrypt");
        if (encryptedPayload) {
            if (!hasEncryptKey) {
                throw new FeishuVerificationException(
                    "Encrypted Feishu event received without encrypt key"
                );
            }
            if (hasSignature) {
                verifySignature(raw, headers, encryptKey);
            }
            var encrypted = payload.get("encrypt");
            if (!(encrypted instanceof String text) || text.isEmpty()) {
                throw new FeishuVerificationException(
                    "Feishu encrypted payload is empty"
                );
            }
            payload = decryptPayload(encryptKey, text);
        }
        if ("url_verification".equals(payload.get("type"))) {
            var received = payload.get("token");
            if (
                !(received instanceof String token)
                    || !CallbackSigner.constantTimeEqual(
                        token,
                        verificationToken
                    )
            ) {
                throw new FeishuVerificationException(
                    "Invalid Feishu verification token"
                );
            }
            var challenge = payload.get("challenge");
            if (
                !(challenge instanceof String text)
                    || text.isEmpty()
            ) {
                throw new FeishuVerificationException(
                    "Feishu challenge is missing"
                );
            }
            return new FeishuEvent(
                "challenge",
                null,
                null,
                Map.of(),
                text
            );
        }
        if (encryptedPayload && hasEncryptKey && !hasSignature) {
            throw new FeishuVerificationException(
                "Missing Feishu signature headers"
            );
        }
        if (
            payload.get("action") instanceof Map<?, ?>
                && (truthy(payload.get("open_id"))
                    || payload.get("operator") instanceof Map<?, ?>)
        ) {
            var received = payload.get("token");
            if (
                !(received instanceof String token)
                    || !CallbackSigner.constantTimeEqual(
                        token,
                        verificationToken
                    )
            ) {
                throw new FeishuVerificationException(
                    "Invalid Feishu verification token"
                );
            }
            return new FeishuEvent(
                "card_action",
                nullableCrop(payload.get("event_id"), 128),
                "card.action.trigger",
                payload,
                null
            );
        }
        if (!(payload.get("header") instanceof Map<?, ?> header)) {
            throw new FeishuVerificationException(
                "Feishu event header is missing"
            );
        }
        var received = header.get("token");
        if (
            !(received instanceof String token)
                || !CallbackSigner.constantTimeEqual(
                    token,
                    verificationToken
                )
        ) {
            throw new FeishuVerificationException(
                "Invalid Feishu verification token"
            );
        }
        if (!(payload.get("event") instanceof Map<?, ?> event)) {
            throw new FeishuVerificationException(
                "Feishu event body is missing"
            );
        }
        return new FeishuEvent(
            "event",
            nullableCrop(header.get("event_id"), 128),
            stringOrEmpty(header.get("event_type")),
            toStringMap(event),
            null
        );
    }

    public static Map<String, Object> decryptPayload(
        String encryptKey,
        String encrypted
    ) {
        byte[] raw;
        try {
            raw = Base64.getDecoder().decode(encrypted);
        } catch (IllegalArgumentException exception) {
            throw new FeishuVerificationException(
                "Feishu encrypted payload is not valid base64"
            );
        }
        if (raw.length < 32 || raw.length % 16 != 0) {
            throw new FeishuVerificationException(
                "Feishu encrypted payload has invalid length"
            );
        }
        try {
            var digest = MessageDigest.getInstance("SHA-256")
                .digest(encryptKey.getBytes(StandardCharsets.UTF_8));
            var cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(
                Cipher.DECRYPT_MODE,
                new SecretKeySpec(digest, "AES"),
                new IvParameterSpec(Arrays.copyOfRange(raw, 0, 16))
            );
            var plain = cipher.doFinal(
                Arrays.copyOfRange(raw, 16, raw.length)
            );
            var parsed = CODEC.parse(
                new String(plain, StandardCharsets.UTF_8)
            );
            if (!(parsed instanceof Map<?, ?> map)) {
                throw new FeishuVerificationException(
                    "Feishu event payload must be a JSON object"
                );
            }
            return toStringMap(map);
        } catch (GeneralSecurityException | RuntimeException exception) {
            if (exception instanceof FeishuVerificationException verification) {
                throw verification;
            }
            throw new FeishuVerificationException(
                "Feishu encrypted payload could not be decrypted"
            );
        }
    }

    private static void verifySignature(
        byte[] raw,
        Headers headers,
        String encryptKey
    ) {
        var timestamp = header(headers, HeaderKind.TIMESTAMP);
        var nonce = header(headers, HeaderKind.NONCE);
        var provided = header(headers, HeaderKind.SIGNATURE);
        if (
            timestamp.isEmpty()
                || nonce.isEmpty()
                || provided.isEmpty()
        ) {
            throw new FeishuVerificationException(
                "Missing Feishu signature headers"
            );
        }
        var expected = sha256Hex(
            (timestamp + nonce + encryptKey)
                .getBytes(StandardCharsets.UTF_8),
            raw
        );
        if (
            !CallbackSigner.constantTimeEqual(
                provided.toLowerCase(),
                expected
            )
        ) {
            throw new FeishuVerificationException(
                "Invalid Feishu event signature"
            );
        }
    }

    private static String sha256Hex(byte[] prefix, byte[] body) {
        try {
            var digest = MessageDigest.getInstance("SHA-256");
            digest.update(prefix);
            digest.update(body);
            return HexFormat.of().formatHex(digest.digest());
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException(
                "SHA-256 is not available",
                exception
            );
        }
    }

    private static Map<String, Object> parseObject(
        byte[] raw,
        String message
    ) {
        Object parsed;
        try {
            parsed = CODEC.parse(
                new String(raw, StandardCharsets.UTF_8)
            );
        } catch (RuntimeException exception) {
            throw new FeishuVerificationException(message);
        }
        if (!(parsed instanceof Map<?, ?> map)) {
            throw new FeishuVerificationException(
                "Feishu event body must be a JSON object"
            );
        }
        return toStringMap(map);
    }

    private enum HeaderKind {
        TIMESTAMP,
        NONCE,
        SIGNATURE
    }

    private static String header(Headers headers, HeaderKind kind) {
        if (headers == null) {
            return "";
        }
        var value = switch (kind) {
            case TIMESTAMP -> headers.timestamp();
            case NONCE -> headers.nonce();
            case SIGNATURE -> headers.signature();
        };
        return value == null ? "" : value.strip();
    }

    private static Map<String, Object> toStringMap(Map<?, ?> map) {
        var result = new LinkedHashMap<String, Object>();
        map.forEach((key, value) -> result.put(String.valueOf(key), value));
        return result;
    }

    private static String nullableCrop(Object value, int maxLength) {
        var text = stringOrEmpty(value);
        if (text.isEmpty()) {
            return null;
        }
        return NotificationTemplates.truncate(text, maxLength);
    }

    private static String stringOrEmpty(Object value) {
        return value == null ? "" : String.valueOf(value);
    }

    private static boolean truthy(Object value) {
        return NotificationTemplates.isTruthy(value);
    }
}
