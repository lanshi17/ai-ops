package dev.lanshi.aiops.infrastructure.security;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.Map;

/**
 * Canonical JSON for approval params and the sha256 digest bound to approvals.
 */
public final class ApprovalParamsHash {

    private ApprovalParamsHash() {}

    public static String paramsHash(Object params) {
        var canonical = canonicalJson(params == null ? Map.of() : params);
        var digest = sha256Hex(canonical);
        return "sha256:" + digest;
    }

    public static String normalize(String value) {
        var text = (value == null ? "None" : value).trim().toLowerCase();
        var hexPart = text.startsWith("sha256:") ? text.substring(7) : text;
        if (!hexPart.matches("[0-9a-f]{64}")) {
            throw new IllegalArgumentException(
                "approved_params_hash must be sha256:<64 hex characters>"
            );
        }
        return "sha256:" + hexPart;
    }

    public static String canonicalJson(Object value) {
        var out = new StringBuilder();
        writeValue(out, value);
        return out.toString();
    }

    private static void writeValue(StringBuilder out, Object value) {
        if (value == null) {
            out.append("null");
            return;
        }
        if (value instanceof Boolean bool) {
            out.append(bool ? "true" : "false");
            return;
        }
        if (value instanceof Number number) {
            writeNumber(out, number);
            return;
        }
        if (value instanceof CharSequence text) {
            writeString(out, text.toString());
            return;
        }
        if (value instanceof Map<?, ?> map) {
            writeMap(out, map);
            return;
        }
        if (value instanceof Collection<?> items) {
            writeIterable(out, items);
            return;
        }
        if (value instanceof Object[] array) {
            writeIterable(out, Arrays.asList(array));
            return;
        }
        throw new IllegalArgumentException(
            "Unsupported canonical JSON value: " + value.getClass().getName()
        );
    }

    private static void writeMap(StringBuilder out, Map<?, ?> map) {
        var entries = new ArrayList<Map.Entry<?, ?>>(map.entrySet());
        entries.sort(Comparator.comparing(entry -> String.valueOf(entry.getKey())));
        out.append('{');
        var first = true;
        for (var entry : entries) {
            if (!first) {
                out.append(',');
            }
            first = false;
            writeString(out, String.valueOf(entry.getKey()));
            out.append(':');
            writeValue(out, entry.getValue());
        }
        out.append('}');
    }

    private static void writeIterable(StringBuilder out, Collection<?> items) {
        out.append('[');
        var first = true;
        for (var item : items) {
            if (!first) {
                out.append(',');
            }
            first = false;
            writeValue(out, item);
        }
        out.append(']');
    }

    private static void writeNumber(StringBuilder out, Number number) {
        if (number instanceof Integer
            || number instanceof Long
            || number instanceof Short
            || number instanceof Byte
            || number instanceof BigInteger) {
            out.append(number);
            return;
        }
        if (number instanceof BigDecimal decimal) {
            out.append(decimal.toPlainString());
            return;
        }
        double value = number.doubleValue();
        if (Double.isNaN(value)) {
            out.append("NaN");
        } else if (Double.isInfinite(value)) {
            out.append(value > 0 ? "Infinity" : "-Infinity");
        } else {
            out.append(pythonFloatText(value));
        }
    }

    private static String pythonFloatText(double value) {
        var text = Double.toString(value);
        if (value == 0.0 && Double.doubleToRawLongBits(value) < 0) {
            return "-0.0";
        }
        int exponentIndex = text.indexOf('E');
        if (exponentIndex < 0) {
            return text;
        }
        var mantissa = text.substring(0, exponentIndex);
        if (mantissa.endsWith(".0")) {
            mantissa = mantissa.substring(0, mantissa.length() - 2);
        }
        var exponent = Integer.parseInt(text.substring(exponentIndex + 1));
        var sign = exponent < 0 ? '-' : '+';
        var magnitude = Math.abs(exponent);
        var exponentText = magnitude < 10 ? "0" + magnitude : Integer.toString(magnitude);
        return mantissa + "e" + sign + exponentText;
    }

    private static void writeString(StringBuilder out, String text) {
        out.append('"');
        text.codePoints().forEach(codePoint -> {
            switch (codePoint) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\b' -> out.append("\\b");
                case '\f' -> out.append("\\f");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (codePoint < 0x20) {
                        out.append(String.format("\\u%04x", codePoint));
                    } else {
                        out.appendCodePoint(codePoint);
                    }
                }
            }
        });
        out.append('"');
    }

    private static String sha256Hex(String text) {
        try {
            var digest = MessageDigest.getInstance("SHA-256")
                .digest(text.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is not available", exception);
        }
    }
}
