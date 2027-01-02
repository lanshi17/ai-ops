package dev.lanshi.aiops.infrastructure.integrations.approvals;

import java.nio.charset.StandardCharsets;

/**
 * Stable dashboard links shared by notification templates and Feishu cards.
 */
public final class DashboardLinks {

    private static final char[] HEX = "0123456789ABCDEF".toCharArray();

    private DashboardLinks() {}

    public static String incidentUrl(String dashboardUrl, String incidentId) {
        return stripTrailingSlash(dashboardUrl)
            + "/incidents/"
            + encodePathSegment(incidentId == null ? "" : incidentId);
    }

    static String stripTrailingSlash(String value) {
        var result = value == null ? "" : value;
        while (result.endsWith("/")) {
            result = result.substring(0, result.length() - 1);
        }
        return result;
    }

    static String encodePathSegment(String value) {
        var out = new StringBuilder();
        for (byte item : value.getBytes(StandardCharsets.UTF_8)) {
            int code = item & 0xff;
            if (isUnreserved(code)) {
                out.append((char) code);
            } else {
                out.append('%')
                    .append(HEX[code >>> 4])
                    .append(HEX[code & 0x0f]);
            }
        }
        return out.toString();
    }

    private static boolean isUnreserved(int code) {
        return (code >= 'A' && code <= 'Z')
            || (code >= 'a' && code <= 'z')
            || (code >= '0' && code <= '9')
            || code == '-'
            || code == '_'
            || code == '.'
            || code == '~';
    }
}
