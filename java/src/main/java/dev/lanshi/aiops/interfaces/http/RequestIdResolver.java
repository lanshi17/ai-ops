package dev.lanshi.aiops.interfaces.http;

import dev.lanshi.aiops.infrastructure.security.RequestIds;

/**
 * Resolves the request id from the incoming header or generates a new one.
 */
final class RequestIdResolver {

    static final String ATTRIBUTE = "aiops.requestId";
    static final String HEADER = "X-Request-ID";

    private RequestIdResolver() {}

    static String resolve(String supplied) {
        if (supplied == null) {
            return RequestIds.newRequestId();
        }
        var trimmed = supplied.strip();
        if (trimmed.isEmpty() || trimmed.length() > 128) {
            if (!trimmed.isEmpty() && printableAscii(trimmed)) {
                return trimmed.substring(0, 128);
            }
            return RequestIds.newRequestId();
        }
        if (!printableAscii(trimmed)) {
            return RequestIds.newRequestId();
        }
        return trimmed;
    }

    static String fromRequest(jakarta.servlet.http.HttpServletRequest request) {
        var existing = request.getAttribute(ATTRIBUTE);
        if (existing instanceof String text && !text.isBlank()) {
            return text;
        }
        return resolve(request.getHeader(HEADER));
    }

    private static boolean printableAscii(String value) {
        return value.chars().allMatch(ch -> ch >= 32 && ch < 127);
    }
}
