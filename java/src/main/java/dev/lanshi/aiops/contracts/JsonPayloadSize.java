package dev.lanshi.aiops.contracts;

import java.nio.charset.StandardCharsets;
import java.util.Collection;
import java.util.Map;

/**
 * Estimates UTF-8 size using Python json.dumps default separators
 * (", " and ": ") with ensure_ascii=False, matching the Pydantic validators.
 */
final class JsonPayloadSize {

    private JsonPayloadSize() {}

    static int utf8Size(Object value) {
        var out = new StringBuilder();
        writeValue(out, value);
        return out.toString().getBytes(StandardCharsets.UTF_8).length;
    }

    private static void writeValue(StringBuilder out, Object value) {
        if (value == null) {
            out.append("null");
        } else if (value instanceof Boolean bool) {
            out.append(bool ? "true" : "false");
        } else if (value instanceof Number number) {
            out.append(number);
        } else if (value instanceof CharSequence text) {
            writeString(out, text.toString());
        } else if (value instanceof Map<?, ?> map) {
            out.append('{');
            var first = true;
            for (var entry : map.entrySet()) {
                if (!first) {
                    out.append(", ");
                }
                first = false;
                writeString(out, String.valueOf(entry.getKey()));
                out.append(": ");
                writeValue(out, entry.getValue());
            }
            out.append('}');
        } else if (value instanceof Collection<?> items) {
            out.append('[');
            var first = true;
            for (var item : items) {
                if (!first) {
                    out.append(", ");
                }
                first = false;
                writeValue(out, item);
            }
            out.append(']');
        } else if (value.getClass().isArray()) {
            int length = java.lang.reflect.Array.getLength(value);
            out.append('[');
            for (int index = 0; index < length; index++) {
                if (index > 0) {
                    out.append(", ");
                }
                writeValue(out, java.lang.reflect.Array.get(value, index));
            }
            out.append(']');
        } else {
            writeString(out, String.valueOf(value));
        }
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
}
