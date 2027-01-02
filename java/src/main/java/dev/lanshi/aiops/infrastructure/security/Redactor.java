package dev.lanshi.aiops.infrastructure.security;

import java.lang.reflect.Array;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.regex.Pattern;

/**
 * Secret redaction and size capping for logs, AI context and persisted payloads.
 */
public final class Redactor {

    private static final Pattern SENSITIVE_KEY = Pattern.compile(
        "(?i)(secret|token|password|passwd|credential|authorization|api[_-]?key|private[_-]?key|session|cookie)"
    );
    private static final Pattern BEARER = Pattern.compile(
        "(?i)\\bBearer\\s+[A-Za-z0-9._~+/=-]{4,}"
    );
    private static final Pattern KEY_VALUE_SECRET = Pattern.compile(
        "(?i)\\b(secret|token|password|passwd|api[_-]?key|authorization)\\b(\\s*[:=]\\s*)([^\\s,;\"']+)"
    );
    private static final Pattern HEX_SECRET = Pattern.compile(
        "\\b[0-9a-fA-F]{32,}\\b"
    );
    private static final Pattern KNOWN_TOKEN = Pattern.compile(
        "\\b(?:sk|ghp|gho|glpat|xox[baprs])[-_][A-Za-z0-9_-]{8,}\\b"
    );
    private static final int DEFAULT_MAX_STRING = 4096;
    private static final int DEFAULT_MAX_DEPTH = 8;
    private static final int DEFAULT_MAX_ITEMS = 200;
    private static final String TRUNCATED_SUFFIX = "...[TRUNCATED]";

    private Redactor() {}

    public static String redactText(Object value) {
        return redactText(value, null);
    }

    public static String redactText(Object value, Integer maxLength) {
        var text = value == null ? "" : String.valueOf(value);
        text = BEARER.matcher(text).replaceAll("Bearer [REDACTED]");
        text = KEY_VALUE_SECRET.matcher(text).replaceAll(match ->
            match.group(1) + match.group(2) + "[REDACTED]"
        );
        text = KNOWN_TOKEN.matcher(text).replaceAll("[REDACTED]");
        text = HEX_SECRET.matcher(text).replaceAll("[REDACTED_HEX]");
        if (maxLength != null && text.length() > maxLength) {
            var keep = Math.max(0, maxLength - TRUNCATED_SUFFIX.length());
            text = text.substring(0, keep) + TRUNCATED_SUFFIX;
        }
        return text;
    }

    public static Object redactData(Object value) {
        return redactData(value, DEFAULT_MAX_STRING, DEFAULT_MAX_DEPTH, DEFAULT_MAX_ITEMS);
    }

    public static Object redactData(
        Object value,
        int maxString,
        int maxDepth,
        int maxItems
    ) {
        return redactData(value, maxString, maxDepth, maxItems, 0);
    }

    private static Object redactData(
        Object value,
        int maxString,
        int maxDepth,
        int maxItems,
        int depth
    ) {
        if (depth > maxDepth) {
            return "[TRUNCATED_DEPTH]";
        }
        if (value == null || value instanceof Boolean || value instanceof Number) {
            return value;
        }
        if (value instanceof CharSequence text) {
            return redactText(text.toString(), maxString);
        }
        if (value instanceof java.util.Map<?, ?> map) {
            return redactMap(map, maxString, maxDepth, maxItems, depth);
        }
        if (value instanceof Collection<?> items) {
            return redactCollection(items, maxString, maxDepth, maxItems, depth);
        }
        if (value.getClass().isArray()) {
            var items = new ArrayList<>();
            int length = Array.getLength(value);
            for (int index = 0; index < length; index++) {
                items.add(Array.get(value, index));
            }
            return redactCollection(items, maxString, maxDepth, maxItems, depth);
        }
        return redactText(value, maxString);
    }

    private static Object redactMap(
        java.util.Map<?, ?> map,
        int maxString,
        int maxDepth,
        int maxItems,
        int depth
    ) {
        var result = new LinkedHashMap<String, Object>();
        int index = 0;
        for (var entry : map.entrySet()) {
            if (index >= maxItems) {
                result.put("_truncated", true);
                break;
            }
            index++;
            var key = String.valueOf(entry.getKey());
            if (SENSITIVE_KEY.matcher(key).find()) {
                result.put(key, "[REDACTED]");
            } else {
                result.put(
                    key,
                    redactData(entry.getValue(), maxString, maxDepth, maxItems, depth + 1)
                );
            }
        }
        return result;
    }

    private static Object redactCollection(
        Collection<?> items,
        int maxString,
        int maxDepth,
        int maxItems,
        int depth
    ) {
        var result = new ArrayList<>();
        int index = 0;
        boolean truncated = false;
        for (var item : items) {
            if (index >= maxItems) {
                truncated = true;
                break;
            }
            index++;
            result.add(redactData(item, maxString, maxDepth, maxItems, depth + 1));
        }
        if (truncated) {
            result.add("[TRUNCATED]");
        }
        return result;
    }
}
