package dev.lanshi.aiops.contracts;

import java.time.Instant;
import java.util.Collections;
import java.util.List;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import dev.lanshi.aiops.domain.network.IpAddresses;
import dev.lanshi.aiops.domain.time.Timestamps;

/**
 * Shared request validation and normalization rules for contract records.
 */
public final class ContractChecks {

    public static final Set<String> ALLOWED_SEVERITIES = Set.of(
        "critical",
        "high",
        "medium",
        "low",
        "info",
        "warning"
    );
    private static final String SEVERITY_LIST =
        "['critical', 'high', 'info', 'low', 'medium', 'warning']";
    private static final Pattern SOURCE_PATTERN = Pattern.compile(
        "^[a-z][a-z0-9_.-]{0,63}$"
    );
    private static final Pattern MACHINE_ID_PATTERN = Pattern.compile(
        "^[a-z0-9][a-z0-9_.-]{0,63}$"
    );
    private static final Pattern ACTION_KIND_PATTERN = Pattern.compile(
        "^[a-z_]{1,32}$"
    );
    private static final Pattern DSH_PI_MODE_PATTERN = Pattern.compile(
        "^(read-only|workspace-write|danger-full-access)$"
    );
    private static final Pattern DSH_PI_DECISION_PATTERN = Pattern.compile(
        "^(approved|rejected|cancelled)$"
    );

    private ContractChecks() {}

    public static String requiredTrimmed(
        String value,
        String field,
        int maxLength
    ) {
        if (value == null) {
            throw violation(field, "Field required", "missing");
        }
        var text = value.strip();
        rejectControlChars(text, field);
        if (text.isEmpty()) {
            throw violation(field, field + " must not be empty", "value_error");
        }
        checkMaxLength(text, field, maxLength);
        return text;
    }

    public static String requiredTrimmedMin(
        String value,
        String field,
        int minLength,
        int maxLength
    ) {
        if (value == null) {
            throw violation(field, "Field required", "missing");
        }
        var text = value.strip();
        rejectControlChars(text, field);
        if (text.isEmpty()) {
            throw violation(field, field + " must not be empty", "value_error");
        }
        int length = text.codePointCount(0, text.length());
        if (length < minLength) {
            throw violation(
                field,
                "String should have at least " + minLength + " characters",
                "string_too_short"
            );
        }
        checkMaxLength(text, field, maxLength);
        return text;
    }

    public static String optionalStrippedAllowEmpty(
        String value,
        String field,
        int maxLength
    ) {
        if (value == null) {
            return null;
        }
        var text = value.strip();
        rejectControlChars(text, field);
        checkMaxLength(text, field, maxLength);
        return text;
    }

    public static String optionalTrimmed(
        String value,
        String field,
        int maxLength
    ) {
        if (value == null) {
            return null;
        }
        return requiredTrimmed(value, field, maxLength);
    }

    public static String optionalTrimmedOrNull(
        String value,
        String field,
        int maxLength
    ) {
        if (value == null) {
            return null;
        }
        var text = value.strip();
        if (text.isEmpty()) {
            return null;
        }
        rejectControlChars(text, field);
        checkMaxLength(text, field, maxLength);
        return text;
    }

    public static String requiredRaw(String value, String field, int maxLength) {
        if (value == null) {
            throw violation(field, "Field required", "missing");
        }
        checkMaxLength(value, field, maxLength);
        return value;
    }

    public static String optionalRaw(String value, String field, int maxLength) {
        if (value == null) {
            return null;
        }
        checkMaxLength(value, field, maxLength);
        return value;
    }

    public static String rejectControlChars(String value, String field) {
        if (value != null
            && value.codePoints().anyMatch(codePoint ->
                codePoint < 32 || codePoint == 127
            )) {
            throw violation(
                field,
                field + " must not contain control characters",
                "value_error"
            );
        }
        return value;
    }

    public static void checkMaxLength(String value, String field, int maxLength) {
        if (value.codePointCount(0, value.length()) > maxLength) {
            throw violation(
                field,
                "String should have at most " + maxLength + " characters",
                "string_too_long"
            );
        }
    }

    public static void checkRange(
        Integer value,
        String field,
        int minimum,
        int maximum
    ) {
        if (value == null) {
            return;
        }
        if (value < minimum || value > maximum) {
            throw violation(
                field,
                "Input should be between " + minimum + " and " + maximum,
                "greater_than_equal"
            );
        }
    }

    public static Integer requireRange(
        Integer value,
        String field,
        int minimum,
        int maximum
    ) {
        if (value == null) {
            throw violation(field, "Field required", "missing");
        }
        checkRange(value, field, minimum, maximum);
        return value;
    }

    public static Long requireNonNegative(Long value, String field) {
        if (value == null) {
            throw violation(field, "Field required", "missing");
        }
        return nonNegative(value, field);
    }

    public static Long nonNegative(Long value, String field) {
        if (value != null && value < 0) {
            throw violation(
                field,
                "Input should be greater than or equal to 0",
                "greater_than_equal"
            );
        }
        return value;
    }

    public static Double finiteDouble(
        Double value,
        String field,
        double minimum,
        double maximum
    ) {
        if (value == null) {
            return null;
        }
        if (!Double.isFinite(value)) {
            throw violation(field, "value must be finite", "value_error");
        }
        if (value < minimum || value > maximum) {
            throw violation(
                field,
                "Input should be between " + minimum + " and " + maximum,
                "less_than_equal"
            );
        }
        return value;
    }

    public static Integer literalOne(Integer value, String field) {
        if (value == null) {
            return Integer.valueOf(1);
        }
        if (value != 1) {
            throw violation(field, "Input should be 1", "literal_error");
        }
        return value;
    }

    public static Map<String, Integer> countMap(
        Map<String, Integer> value,
        String field
    ) {
        if (value == null) {
            return Map.of();
        }
        if (value.size() > 32) {
            throw violation(
                field,
                field + " has too many keys",
                "value_error"
            );
        }
        var cleaned = new LinkedHashMap<String, Integer>();
        for (var entry : value.entrySet()) {
            var key = entry.getKey();
            if (key == null
                || key.strip().isEmpty()
                || key.length() > 64
                || key.codePoints().anyMatch(codePoint ->
                    codePoint < 32 || codePoint == 127
                )) {
                throw violation(
                    field,
                    field + " keys must be short non-empty strings",
                    "value_error"
                );
            }
            var count = entry.getValue();
            if (count == null || count < 0 || count > 1_000_000_000) {
                throw violation(
                    field,
                    field + " values must be non-negative integers",
                    "value_error"
                );
            }
            cleaned.put(key.strip(), count);
        }
        return Collections.unmodifiableMap(cleaned);
    }

    public static List<String> sourceIps(List<String> values) {
        if (values == null) {
            return List.of();
        }
        if (values.size() > 500) {
            throw violation(
                "source_ips",
                "List should have at most 500 items",
                "too_long"
            );
        }
        var seen = new java.util.LinkedHashSet<String>();
        for (var value : values) {
            if (value == null) {
                throw violation(
                    "source_ips",
                    "source_ips must contain valid IP addresses",
                    "value_error"
                );
            }
            try {
                seen.add(IpAddresses.normalizeAddress(value));
            } catch (IllegalArgumentException exception) {
                throw violation(
                    "source_ips",
                    "source_ips must contain valid IP addresses",
                    "value_error"
                );
            }
        }
        return List.copyOf(seen);
    }

    public static Instant parseOccurredAt(String value) {
        var parsed = Timestamps.parseDatetime(value);
        return parsed != null ? parsed : Timestamps.utcNow();
    }

    public static String source(String value) {
        if (value == null) {
            throw violation("source", "Field required", "missing");
        }
        var text = value.strip().toLowerCase();
        if (!SOURCE_PATTERN.matcher(text).matches()) {
            throw violation(
                "source",
                "source must match ^[a-z][a-z0-9_.-]{0,63}$",
                "value_error"
            );
        }
        return text;
    }

    public static String severity(String value) {
        if (value == null) {
            throw violation("severity", "Field required", "missing");
        }
        var text = value.strip().toLowerCase();
        if (!ALLOWED_SEVERITIES.contains(text)) {
            throw violation(
                "severity",
                "severity must be one of " + SEVERITY_LIST,
                "value_error"
            );
        }
        return text;
    }

    public static String machineIdOptional(String value) {
        if (value == null) {
            return null;
        }
        var text = value.strip().toLowerCase();
        if (text.isEmpty()) {
            throw violation(
                "machine_id",
                "machine_id must not be empty",
                "value_error"
            );
        }
        if (!MACHINE_ID_PATTERN.matcher(text).matches()) {
            throw violation(
                "machine_id",
                "machine_id has invalid format",
                "value_error"
            );
        }
        return text;
    }

    public static Map<String, Object> jsonMap(
        Map<String, Object> value,
        String field,
        int maxBytes,
        String sizeMessage
    ) {
        if (value == null) {
            return Map.of();
        }
        int size;
        try {
            size = JsonPayloadSize.utf8Size(value);
        } catch (RuntimeException exception) {
            throw violation(
                field,
                field + " must be JSON-serializable",
                "value_error"
            );
        }
        if (size > maxBytes) {
            throw violation(field, sizeMessage, "value_error");
        }
        return Collections.unmodifiableMap(new LinkedHashMap<String, Object>(value));
    }

    public static String guidance(String value) {
        if (value == null) {
            throw violation("guidance", "Field required", "missing");
        }
        var text = value.strip();
        if (text.isEmpty()) {
            throw violation(
                "guidance",
                "guidance must not be empty",
                "value_error"
            );
        }
        boolean invalid = text.codePoints().anyMatch(codePoint ->
            (codePoint < 32 && codePoint != '\n' && codePoint != '\r' && codePoint != '\t')
                || codePoint == 127
        );
        if (invalid) {
            throw violation(
                "guidance",
                "guidance must not contain control characters",
                "value_error"
            );
        }
        checkMaxLength(text, "guidance", 2000);
        return text;
    }

    public static String permissionMode(String value) {
        if (value == null) {
            throw violation("permission_mode", "Field required", "missing");
        }
        if (!DSH_PI_MODE_PATTERN.matcher(value).matches()) {
            throw violation(
                "permission_mode",
                "Input should be 'read-only', 'workspace-write' or 'danger-full-access'",
                "literal_error"
            );
        }
        return value;
    }

    public static Map<String, Object> copyMapOrNull(Map<String, Object> value) {
        if (value == null) {
            return null;
        }
        return Collections.unmodifiableMap(new LinkedHashMap<String, Object>(value));
    }

    public static List<String> copyStringListOrNull(List<String> value) {
        if (value == null) {
            return null;
        }
        return List.copyOf(value);
    }

    public static String literal(
        String value,
        String field,
        Set<String> allowed,
        String defaultValue,
        String message
    ) {
        if (value == null) {
            return defaultValue;
        }
        if (!allowed.contains(value)) {
            throw violation(field, message, "literal_error");
        }
        return value;
    }

    public static String logSummary(String value) {
        if (value == null) {
            return null;
        }
        checkMaxLength(value, "log_summary", 2000);
        var text = value.strip();
        boolean invalid = text.codePoints().anyMatch(codePoint ->
            codePoint < 32
                && codePoint != '\n'
                && codePoint != '\r'
                && codePoint != '\t'
        );
        if (invalid) {
            throw violation(
                "log_summary",
                "log_summary must not contain control characters",
                "value_error"
            );
        }
        return text;
    }

    public static String permissionDecision(String value) {
        if (value == null) {
            throw violation("decision", "Field required", "missing");
        }
        if (!DSH_PI_DECISION_PATTERN.matcher(value).matches()) {
            throw violation(
                "decision",
                "Input should be 'approved', 'rejected' or 'cancelled'",
                "literal_error"
            );
        }
        return value;
    }

    public static String actionKind(String value) {
        if (value == null) {
            return "approval";
        }
        if (!ACTION_KIND_PATTERN.matcher(value).matches()) {
            throw violation(
                "action_kind",
                "String should match pattern '^[a-z_]{1,32}$'",
                "string_pattern_mismatch"
            );
        }
        return value;
    }

    public static void requireApprovalBinding(
        String approvedParamsHash,
        Map<String, Object> approvedParams
    ) {
        if ((approvedParamsHash == null || approvedParamsHash.isEmpty())
            && approvedParams == null) {
            throw violation(
                "approved_params_hash",
                "Value error, approved_params_hash or approved_params is required",
                "value_error"
            );
        }
    }

    private static ValidationException violation(
        String path,
        String reason,
        String type
    ) {
        return new ValidationException(path, reason, type);
    }
}
