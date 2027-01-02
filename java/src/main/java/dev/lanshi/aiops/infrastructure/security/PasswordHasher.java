package dev.lanshi.aiops.infrastructure.security;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import org.bouncycastle.crypto.generators.SCrypt;

/**
 * Administrator scrypt password hashing matching the Python encoded format:
 * {@code scrypt$n$r$p$salt$hash} with base64url (unpadded) salt and digest.
 */
public final class PasswordHasher {

    public static final int SCRYPT_N = 16384;
    public static final int SCRYPT_R = 8;
    public static final int SCRYPT_P = 1;
    public static final int SCRYPT_DKLEN = 64;
    private static final int SALT_BYTES = 16;
    private static final int MAX_PASSWORD_LENGTH = 1024;
    private static final SecureRandom RANDOM = new SecureRandom();

    private PasswordHasher() {}

    public static String hashPassword(String password, byte[] salt) {
        if (password == null || password.isEmpty()
            || password.length() > MAX_PASSWORD_LENGTH) {
            throw new IllegalArgumentException("password length is out of range");
        }
        var rawSalt = salt == null ? randomSalt() : salt;
        if (rawSalt.length != SALT_BYTES) {
            throw new IllegalArgumentException("salt must be 16 bytes");
        }
        var digest = SCrypt.generate(
            password.getBytes(StandardCharsets.UTF_8),
            rawSalt,
            SCRYPT_N,
            SCRYPT_R,
            SCRYPT_P,
            SCRYPT_DKLEN
        );
        return "scrypt$" + SCRYPT_N + "$" + SCRYPT_R + "$" + SCRYPT_P + "$"
            + encode(rawSalt) + "$" + encode(digest);
    }

    public static void validatePasswordHash(String encoded) {
        if (encoded == null || encoded.length() > 512) {
            throw new IllegalArgumentException("password hash is invalid");
        }
        var parts = encoded.split("\\$");
        if (parts.length != 6 || !parts[0].equals("scrypt")) {
            throw new IllegalArgumentException(
                "password hash must use scrypt$n$r$p$salt$hash"
            );
        }
        int n;
        int r;
        int p;
        try {
            n = Integer.parseInt(parts[1]);
            r = Integer.parseInt(parts[2]);
            p = Integer.parseInt(parts[3]);
        } catch (NumberFormatException exception) {
            throw new IllegalArgumentException(
                "password hash parameters are invalid",
                exception
            );
        }
        if (n != SCRYPT_N || r != SCRYPT_R || p != SCRYPT_P) {
            throw new IllegalArgumentException(
                "password hash parameters are not supported"
            );
        }
        byte[] salt;
        byte[] digest;
        try {
            salt = decode(parts[4]);
            digest = decode(parts[5]);
        } catch (IllegalArgumentException exception) {
            throw new IllegalArgumentException(
                "password hash encoding is invalid",
                exception
            );
        }
        if (salt.length != SALT_BYTES || digest.length != SCRYPT_DKLEN) {
            throw new IllegalArgumentException("password hash lengths are invalid");
        }
    }

    public static boolean verifyPassword(String password, String encoded) {
        if (password == null || password.length() > MAX_PASSWORD_LENGTH
            || encoded == null) {
            return false;
        }
        try {
            validatePasswordHash(encoded);
        } catch (IllegalArgumentException exception) {
            return false;
        }
        var parts = encoded.split("\\$");
        var salt = decode(parts[4]);
        var expected = decode(parts[5]);
        var actual = SCrypt.generate(
            password.getBytes(StandardCharsets.UTF_8),
            salt,
            SCRYPT_N,
            SCRYPT_R,
            SCRYPT_P,
            SCRYPT_DKLEN
        );
        return MessageDigest.isEqual(actual, expected);
    }

    private static byte[] randomSalt() {
        var salt = new byte[SALT_BYTES];
        RANDOM.nextBytes(salt);
        return salt;
    }

    private static String encode(byte[] value) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(value);
    }

    private static byte[] decode(String value) {
        try {
            return Base64.getUrlDecoder().decode(value);
        } catch (IllegalArgumentException exception) {
            throw new IllegalArgumentException(
                "password hash encoding is invalid",
                exception
            );
        }
    }
}
