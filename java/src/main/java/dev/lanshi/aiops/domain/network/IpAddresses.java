package dev.lanshi.aiops.domain.network;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.regex.Pattern;

/**
 * Strict IPv4/IPv6 literal normalization for contracts and network security.
 */
public final class IpAddresses {

    private static final Pattern IPV4 = Pattern.compile(
        "^(0|[1-9][0-9]{0,2})(\\.(0|[1-9][0-9]{0,2})){3}$"
    );
    private static final Pattern IPV6_CHARS = Pattern.compile("^[0-9a-fA-F:.]+$");

    private IpAddresses() {}

    public static String normalizeAddress(String value) {
        var text = value.strip();
        if (IPV4.matcher(text).matches()) {
            var parts = text.split("\\.");
            for (var part : parts) {
                if (Integer.parseInt(part) > 255) {
                    throw new IllegalArgumentException("invalid IPv4 address");
                }
            }
            return text;
        }
        return normalizeIpv6(text);
    }

    public static String normalizeCidr(String value) {
        var text = value.strip();
        int slash = text.indexOf('/');
        if (slash <= 0 || slash != text.lastIndexOf('/')) {
            throw new IllegalArgumentException("invalid CIDR");
        }
        var addressText = text.substring(0, slash);
        var prefixText = text.substring(slash + 1);
        if (prefixText.isEmpty() || !prefixText.chars().allMatch(Character::isDigit)) {
            throw new IllegalArgumentException("invalid CIDR prefix");
        }
        int prefix;
        try {
            prefix = Integer.parseInt(prefixText);
        } catch (NumberFormatException exception) {
            throw new IllegalArgumentException("invalid CIDR prefix", exception);
        }
        if (addressText.contains(":")) {
            byte[] bytes = parseIpv6Bytes(addressText);
            if (prefix < 0 || prefix > 128) {
                throw new IllegalArgumentException("invalid IPv6 prefix");
            }
            maskBytes(bytes, prefix);
            return formatIpv6(bytes) + "/" + prefix;
        }
        var address = normalizeAddress(addressText);
        if (!IPV4.matcher(address).matches()) {
            throw new IllegalArgumentException("invalid IPv4 CIDR");
        }
        if (prefix < 0 || prefix > 32) {
            throw new IllegalArgumentException("invalid IPv4 prefix");
        }
        int numeric = 0;
        for (var part : address.split("\\.")) {
            numeric = (numeric << 8) | Integer.parseInt(part);
        }
        int mask = prefix == 0 ? 0 : (int) (0xFFFFFFFFL << (32 - prefix));
        int network = numeric & mask;
        return "%d.%d.%d.%d/%d".formatted(
            (network >>> 24) & 0xFF,
            (network >>> 16) & 0xFF,
            (network >>> 8) & 0xFF,
            network & 0xFF,
            prefix
        );
    }

    private static String normalizeIpv6(String text) {
        if (!text.contains(":") || !IPV6_CHARS.matcher(text).matches()) {
            throw new IllegalArgumentException("invalid IP address");
        }
        return formatIpv6(parseIpv6Bytes(text));
    }

    private static byte[] parseIpv6Bytes(String text) {
        if (!text.contains(":") || !IPV6_CHARS.matcher(text).matches()) {
            throw new IllegalArgumentException("invalid IPv6 address");
        }
        try {
            return InetAddress.getByName("[" + text + "]").getAddress();
        } catch (UnknownHostException exception) {
            throw new IllegalArgumentException("invalid IPv6 address", exception);
        }
    }

    private static void maskBytes(byte[] bytes, int prefix) {
        for (int index = 0; index < bytes.length; index++) {
            int bitsBefore = index * 8;
            if (bitsBefore >= prefix) {
                bytes[index] = 0;
            } else if (bitsBefore + 8 > prefix) {
                int keep = prefix - bitsBefore;
                int mask = (0xFF << (8 - keep)) & 0xFF;
                bytes[index] = (byte) (bytes[index] & mask);
            }
        }
    }

    private static String formatIpv6(byte[] bytes) {
        if (bytes.length != 16) {
            throw new IllegalArgumentException("invalid IPv6 address");
        }
        int[] groups = new int[8];
        for (int index = 0; index < 8; index++) {
            groups[index] = ((bytes[index * 2] & 0xFF) << 8) | (bytes[index * 2 + 1] & 0xFF);
        }
        int bestStart = -1;
        int bestLength = 0;
        for (int index = 0; index < 8; ) {
            if (groups[index] != 0) {
                index++;
                continue;
            }
            int start = index;
            while (index < 8 && groups[index] == 0) {
                index++;
            }
            int length = index - start;
            if (length >= 2 && length > bestLength) {
                bestStart = start;
                bestLength = length;
            }
        }
        var out = new StringBuilder();
        for (int index = 0; index < 8; index++) {
            if (index == bestStart) {
                out.append("::");
                index += bestLength - 1;
                continue;
            }
            if (index > 0 && !(index == bestStart + bestLength && bestStart >= 0)) {
                out.append(':');
            }
            out.append(Integer.toHexString(groups[index]));
        }
        return out.toString();
    }
}
