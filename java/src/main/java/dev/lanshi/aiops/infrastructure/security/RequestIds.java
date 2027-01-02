package dev.lanshi.aiops.infrastructure.security;

import java.security.SecureRandom;
import java.util.HexFormat;

/**
 * Generates opaque request identifiers.
 */
public final class RequestIds {

    private static final SecureRandom RANDOM = new SecureRandom();

    private RequestIds() {}

    public static String newRequestId() {
        var bytes = new byte[8];
        RANDOM.nextBytes(bytes);
        return "req-" + HexFormat.of().formatHex(bytes);
    }
}
