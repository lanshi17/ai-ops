package dev.lanshi.aiops.infrastructure.execution.registry;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Minimal JSON Schema validator for action parameter object schemas.
 */
public final class ActionSchemaValidator {

    public record SchemaViolation(String path, String reason) {}

    private ActionSchemaValidator() {}

    public static List<SchemaViolation> validate(
        Map<String, Object> schema,
        Object value
    ) {
        var violations = new ArrayList<SchemaViolation>();
        validate(schema, value, "", violations);
        return violations;
    }

    private static void validate(
        Map<?, ?> schema,
        Object value,
        String path,
        List<SchemaViolation> violations
    ) {
        var type = schema.get("type");
        if (type instanceof String typeName && value != null) {
            boolean matches = switch (typeName) {
                case "object" -> value instanceof Map<?, ?>;
                case "string" -> value instanceof String;
                case "integer" -> isIntegralNumber(value);
                case "number" -> value instanceof Number;
                case "boolean" -> value instanceof Boolean;
                case "array" -> value instanceof List<?>;
                default -> true;
            };
            if (!matches) {
                violations.add(
                    new SchemaViolation(path, "is not of type " + typeName)
                );
                return;
            }
        }
        if (value == null) {
            return;
        }
        if (value instanceof String text) {
            validateString(schema, text, path, violations);
            return;
        }
        if (value instanceof Number number) {
            validateNumber(schema, number, path, violations);
            return;
        }
        if (value instanceof Map<?, ?> map) {
            validateObject(schema, map, path, violations);
            return;
        }
        if (value instanceof List<?> list && schema.get("items") instanceof Map<?, ?> itemSchema) {
            for (int index = 0; index < list.size(); index++) {
                validate(itemSchema, list.get(index), path + "." + index, violations);
            }
        }
    }

    private static void validateString(
        Map<?, ?> schema,
        String text,
        String path,
        List<SchemaViolation> violations
    ) {
        if (schema.get("minLength") instanceof Number min
            && text.codePointCount(0, text.length()) < min.intValue()) {
            violations.add(
                new SchemaViolation(path, "is too short (minLength " + min + ")")
            );
        }
        if (schema.get("maxLength") instanceof Number max
            && text.codePointCount(0, text.length()) > max.intValue()) {
            violations.add(
                new SchemaViolation(path, "is too long (maxLength " + max + ")")
            );
        }
        if (schema.get("pattern") instanceof String pattern
            && !Pattern.compile(pattern).matcher(text).find()) {
            violations.add(
                new SchemaViolation(path, "does not match pattern " + pattern)
            );
        }
        if (schema.get("enum") instanceof List<?> allowed
            && !allowed.contains(text)) {
            violations.add(new SchemaViolation(path, "is not one of " + allowed));
        }
    }

    private static boolean isIntegralNumber(Object value) {
        return value instanceof Integer
            || value instanceof Long
            || value instanceof Short
            || value instanceof Byte;
    }

    private static void validateNumber(
        Map<?, ?> schema,
        Number value,
        String path,
        List<SchemaViolation> violations
    ) {
        var number = new BigDecimal(value.toString());
        if (schema.get("minimum") instanceof Number minimum
            && number.compareTo(new BigDecimal(minimum.toString())) < 0) {
            violations.add(
                new SchemaViolation(path, "is less than minimum " + minimum)
            );
        }
        if (schema.get("maximum") instanceof Number maximum
            && number.compareTo(new BigDecimal(maximum.toString())) > 0) {
            violations.add(
                new SchemaViolation(path, "is greater than maximum " + maximum)
            );
        }
    }

    private static void validateObject(
        Map<?, ?> schema,
        Map<?, ?> map,
        String path,
        List<SchemaViolation> violations
    ) {
        if (schema.get("required") instanceof List<?> required) {
            for (var key : required) {
                if (!map.containsKey(String.valueOf(key))) {
                    violations.add(
                        new SchemaViolation(
                            join(path, String.valueOf(key)),
                            "'" + key + "' is a required property"
                        )
                    );
                }
            }
        }
        var properties = schema.get("properties") instanceof Map<?, ?> props
            ? props
            : Map.of();
        if (Boolean.FALSE.equals(schema.get("additionalProperties"))) {
            for (var key : map.keySet()) {
                if (!properties.containsKey(String.valueOf(key))) {
                    violations.add(
                        new SchemaViolation(
                            join(path, String.valueOf(key)),
                            "Additional properties are not allowed"
                        )
                    );
                }
            }
        }
        for (var entry : properties.entrySet()) {
            var key = String.valueOf(entry.getKey());
            if (map.containsKey(key) && entry.getValue() instanceof Map<?, ?> child) {
                validate(child, map.get(key), join(path, key), violations);
            }
        }
    }

    private static String join(String path, String field) {
        return path.isEmpty() ? field : path + "." + field;
    }
}
