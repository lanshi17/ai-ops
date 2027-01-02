package dev.lanshi.aiops.application.machines;

import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import dev.lanshi.aiops.infrastructure.security.Redactor;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Validation and sanitization for machine inventory report payloads.
 */
public final class InventoryReportValidator {

    private static final Set<String> TOP_LEVEL_KEYS = Set.of(
        "schema_version",
        "machine_id",
        "generated_at",
        "manifest",
        "policy",
        "policy_rule_count",
        "roots",
        "counts",
        "policy_categories",
        "unreadable_policy_categories",
        "manifest_scripts",
        "duplicate_groups",
        "action_catalog",
        "action_catalog_error",
        "scripts",
        "unreadable",
        "ok",
        "inventory_ok",
        "runtime_ok",
        "runtime_bindings",
        "secret_ok",
        "secret_scan",
        "services",
        "service_catalog",
        "listening_ports",
        "ports",
        "containers",
        "docker_containers",
        "certificates",
        "tls_certificates",
        "firewall_rules",
        "network_firewall_rules",
        "dependencies",
        "service_dependencies"
    );
    private static final Set<String> RUNTIME_BINDING_KEYS = Set.of(
        "schema_version",
        "generated_at",
        "inventory",
        "source_inventory",
        "references_count",
        "classification_counts",
        "uncovered_references",
        "references",
        "ok"
    );
    private static final Set<String> SECRET_SCAN_KEYS = Set.of(
        "schema_version",
        "generated_at",
        "scanned_files",
        "findings_count",
        "findings",
        "unreadable",
        "counts_by_severity",
        "counts_by_kind",
        "ok"
    );
    private static final Set<String> SECRET_FINDING_KEYS = Set.of(
        "path",
        "line",
        "kind",
        "key",
        "severity",
        "fingerprint"
    );
    private static final Set<String> SECRET_UNREADABLE_KEYS = Set.of(
        "path",
        "error_type"
    );
    private static final Set<String> UNREADABLE_KEYS = Set.of(
        "path",
        "error",
        "policy_category",
        "policy_reason"
    );
    private static final Set<String> ACTION_CATALOG_KEYS = Set.of(
        "name",
        "description",
        "timeout_seconds",
        "retry_policy",
        "idempotency_key",
        "health_check",
        "risk_level",
        "requires_human",
        "auto_execute",
        "read_only",
        "deduplicate",
        "targets",
        "category",
        "source_script",
        "schema",
        "machine_id",
        "manifest_reference",
        "rollback_action",
        "pre_check_action",
        "post_check_action"
    );
    private static final List<String> CATALOG_SECTION_KEYS = List.of(
        "services",
        "service_catalog",
        "listening_ports",
        "ports",
        "containers",
        "docker_containers",
        "certificates",
        "tls_certificates",
        "firewall_rules",
        "network_firewall_rules",
        "dependencies",
        "service_dependencies"
    );

    private InventoryReportValidator() {}

    public static Map<String, Object> validate(
        Object payload,
        String machineId,
        int maxBytes,
        JsonCodec codec
    ) {
        if (!(payload instanceof Map<?, ?> rawPayload)) {
            throw invalid("Inventory report must be a JSON object");
        }
        var payloadMap = new LinkedHashMap<String, Object>();
        rawPayload.forEach((key, value) -> payloadMap.put(String.valueOf(key), value));
        int size;
        try {
            size = codec.write(payloadMap).getBytes(StandardCharsets.UTF_8).length;
        } catch (RuntimeException exception) {
            throw invalid("Inventory report must be JSON-serializable");
        }
        if (size > maxBytes) {
            throw new ApiError(
                ErrorCode.REQUEST_TOO_LARGE,
                "Inventory report exceeds configured limit",
                Map.of("max_bytes", maxBytes)
            );
        }
        if (!(payloadMap.get("schema_version") instanceof Number version)
            || version.intValue() != 1
            || isFloatNumber(version)) {
            throw invalid("inventory schema_version must be 1");
        }
        var unknown = new TreeSet<String>();
        for (var key : payloadMap.keySet()) {
            if (!TOP_LEVEL_KEYS.contains(key)) {
                unknown.add(key);
            }
        }
        if (!unknown.isEmpty()) {
            throw new ApiError(
                ErrorCode.VALIDATION_ERROR,
                "inventory report contains unknown fields",
                Map.of("unknown", List.copyOf(unknown))
            );
        }
        if (
            payloadMap.get("machine_id") != null
                && !machineId.equals(payloadMap.get("machine_id"))
        ) {
            throw invalid("inventory machine_id does not match the request path");
        }
        var counts = validateCounts(
            payloadMap.get("counts"),
            "inventory counts must be an object",
            "inventory count keys must be non-empty strings",
            "inventory count values must be non-negative integers"
        );
        var policyCategories = validateIntMap(
            payloadMap.getOrDefault("policy_categories", Map.of()),
            "inventory policy_categories must map strings to non-negative integers"
        );
        var unreadablePolicyCategories = validateIntMap(
            payloadMap.getOrDefault("unreadable_policy_categories", Map.of()),
            "inventory unreadable_policy_categories must map strings to non-negative integers"
        );
        var policyRuleCount = nonNegativeInt(
            payloadMap.getOrDefault("policy_rule_count", 0),
            "policy_rule_count must be a non-negative integer"
        );
        for (var key : List.of("manifest", "policy", "generated_at")) {
            var value = payloadMap.get(key);
            if (value != null && !(value instanceof String)) {
                throw invalid("inventory " + key + " must be a string or null");
            }
        }
        var roots = stringList(
            payloadMap.getOrDefault("roots", List.of()),
            "inventory roots must be a list of strings"
        );
        var duplicateGroups = mapList(
            payloadMap.getOrDefault("duplicate_groups", List.of()),
            "inventory duplicate_groups must be a list of objects",
            "inventory duplicate_groups must be a list of objects"
        );
        var actionCatalog = validateActionCatalog(
            payloadMap.getOrDefault("action_catalog", List.of()),
            machineId
        );
        var actionCatalogError = payloadMap.get("action_catalog_error");
        if (actionCatalogError != null && !(actionCatalogError instanceof String)) {
            throw invalid("inventory action_catalog_error must be a string or null");
        }
        var manifestScripts = validateEntries(
            payloadMap,
            "manifest_scripts",
            true,
            false
        );
        var scripts = validateEntries(payloadMap, "scripts", true, false);
        var unreadable = validateEntries(
            payloadMap.get("unreadable") == null
                ? List.of()
                : payloadMap.get("unreadable"),
            "unreadable",
            false,
            true
        );
        if (!(payloadMap.get("ok") instanceof Boolean ok)) {
            throw invalid("inventory ok must be a boolean");
        }
        var inventoryOkRaw = payloadMap.containsKey("inventory_ok")
            ? payloadMap.get("inventory_ok")
            : ok;
        if (!(inventoryOkRaw instanceof Boolean inventoryOk)) {
            throw invalid("inventory_ok must be a boolean");
        }
        var runtimeOkRaw = payloadMap.get("runtime_ok");
        if (runtimeOkRaw != null && !(runtimeOkRaw instanceof Boolean)) {
            throw invalid("runtime_ok must be a boolean or null");
        }
        Boolean runtimeOk = (Boolean) runtimeOkRaw;
        Map<String, Object> runtimeSelected = null;
        if (payloadMap.get("runtime_bindings") != null) {
            runtimeSelected = validateRuntimeBindings(
                payloadMap.get("runtime_bindings")
            );
            boolean bindingOk = (Boolean) runtimeSelected.get("ok");
            if (runtimeOk == null) {
                runtimeOk = bindingOk;
            } else if (runtimeOk != bindingOk) {
                throw invalid("runtime_ok does not match runtime_bindings ok");
            }
        }
        var secretOkRaw = payloadMap.get("secret_ok");
        if (secretOkRaw != null && !(secretOkRaw instanceof Boolean)) {
            throw invalid("secret_ok must be a boolean or null");
        }
        Boolean secretOk = (Boolean) secretOkRaw;
        Map<String, Object> secretSelected = null;
        if (payloadMap.get("secret_scan") != null) {
            secretSelected = validateSecretScan(payloadMap.get("secret_scan"));
            boolean scanOk = (Boolean) secretSelected.get("ok");
            if (secretOk == null) {
                secretOk = scanOk;
            } else if (secretOk != scanOk) {
                throw invalid("secret_ok does not match secret_scan ok");
            }
        }
        var selected = new LinkedHashMap<String, Object>();
        selected.put("schema_version", 1);
        selected.put("machine_id", machineId);
        selected.put("generated_at", payloadMap.get("generated_at"));
        selected.put("manifest", payloadMap.get("manifest"));
        selected.put("policy", payloadMap.get("policy"));
        selected.put("policy_rule_count", policyRuleCount);
        selected.put("roots", roots);
        selected.put("counts", counts);
        selected.put("policy_categories", policyCategories);
        selected.put(
            "unreadable_policy_categories",
            unreadablePolicyCategories
        );
        selected.put("manifest_scripts", manifestScripts);
        selected.put("duplicate_groups", duplicateGroups);
        selected.put("action_catalog", actionCatalog);
        selected.put("action_catalog_error", actionCatalogError);
        selected.put("scripts", scripts);
        selected.put("unreadable", unreadable);
        selected.put("ok", ok);
        selected.put("inventory_ok", inventoryOk);
        selected.put("runtime_ok", runtimeOk);
        selected.put("runtime_bindings", runtimeSelected);
        selected.put("secret_ok", secretOk);
        selected.put("secret_scan", secretSelected);
        for (var catalogKey : CATALOG_SECTION_KEYS) {
            var entries = payloadMap.get(catalogKey);
            if (entries == null) {
                continue;
            }
            if (!(entries instanceof List<?> list)) {
                throw invalid(
                    "inventory " + catalogKey
                        + " must be a list of strings or objects"
                );
            }
            for (var item : list) {
                if (!(item instanceof String) && !(item instanceof Map<?, ?>)) {
                    throw invalid(
                        "inventory " + catalogKey
                            + " must be a list of strings or objects"
                    );
                }
            }
            var trimmed = new ArrayList<>(list.subList(0, Math.min(256, list.size())));
            selected.put(
                catalogKey,
                Redactor.redactData(trimmed, 512, 8, 256)
            );
        }
        return selected;
    }

    private static List<Map<String, Object>> validateActionCatalog(
        Object raw,
        String machineId
    ) {
        if (!(raw instanceof List<?> list)) {
            throw invalid("inventory action_catalog must be a list");
        }
        var selected = new ArrayList<Map<String, Object>>();
        for (var item : list) {
            if (!(item instanceof Map<?, ?> rawItem)) {
                throw invalid("inventory action_catalog entries must be objects");
            }
            var map = copyMap(rawItem);
            var unknown = unknownKeys(map, ACTION_CATALOG_KEYS);
            if (!unknown.isEmpty()) {
                throw new ApiError(
                    ErrorCode.VALIDATION_ERROR,
                    "inventory action_catalog entry contains unknown fields",
                    Map.of("unknown", unknown)
                );
            }
            if (!(map.get("name") instanceof String name) || name.isEmpty()) {
                throw invalid("inventory action_catalog entry requires name");
            }
            if (
                map.get("machine_id") != null
                    && !machineId.equals(map.get("machine_id"))
            ) {
                throw invalid(
                    "inventory action_catalog machine_id must match inventory machine_id"
                );
            }
            for (var key : List.of("machine_id", "manifest_reference")) {
                if (map.containsKey(key) && !(map.get(key) instanceof String)) {
                    throw invalid(
                        "inventory action_catalog " + key + " must be a string"
                    );
                }
            }
            for (var key : List.of(
                "health_check",
                "requires_human",
                "auto_execute",
                "read_only",
                "deduplicate"
            )) {
                if (map.containsKey(key) && !(map.get(key) instanceof Boolean)) {
                    throw invalid(
                        "inventory action_catalog " + key + " must be a boolean"
                    );
                }
            }
            for (var key : List.of("schema", "retry_policy")) {
                if (map.containsKey(key) && !(map.get(key) instanceof Map<?, ?>)) {
                    throw invalid(
                        "inventory action_catalog " + key + " must be an object"
                    );
                }
            }
            if (map.containsKey("timeout_seconds")) {
                var timeout = map.get("timeout_seconds");
                if (
                    !(timeout instanceof Number)
                        || timeout instanceof Boolean
                        || ((Number) timeout).doubleValue() <= 0
                ) {
                    throw invalid(
                        "inventory action_catalog timeout_seconds must be positive"
                    );
                }
            }
            if (map.containsKey("targets") && map.get("targets") != null) {
                if (!(map.get("targets") instanceof List<?> targets)) {
                    throw invalid(
                        "inventory action_catalog targets must be a list of strings or null"
                    );
                }
                for (var target : targets) {
                    if (!(target instanceof String)) {
                        throw invalid(
                            "inventory action_catalog targets must be a list of strings or null"
                        );
                    }
                }
            }
            for (var key : List.of("description", "risk_level", "category")) {
                if (map.containsKey(key) && !(map.get(key) instanceof String)) {
                    throw invalid(
                        "inventory action_catalog " + key + " must be a string"
                    );
                }
            }
            for (var key : List.of(
                "idempotency_key",
                "source_script",
                "rollback_action",
                "pre_check_action",
                "post_check_action"
            )) {
                if (
                    map.containsKey(key)
                        && map.get(key) != null
                        && !(map.get(key) instanceof String)
                ) {
                    throw invalid(
                        "inventory action_catalog " + key + " must be a string or null"
                    );
                }
            }
            selected.add(map);
        }
        return selected;
    }

    private static List<Map<String, Object>> validateEntries(
        Map<String, Object> payload,
        String key,
        boolean required,
        boolean unreadable
    ) {
        if (!payload.containsKey(key) || payload.get(key) == null) {
            if (required) {
                throw invalid("inventory " + key + " must be a list");
            }
            return List.of();
        }
        return validateEntries(payload.get(key), key, required, unreadable);
    }

    private static List<Map<String, Object>> validateEntries(
        Object raw,
        String key,
        boolean required,
        boolean unreadable
    ) {
        if (!(raw instanceof List<?> list)) {
            throw invalid("inventory " + key + " must be a list");
        }
        var result = new ArrayList<Map<String, Object>>();
        for (var entry : list) {
            if (!(entry instanceof Map<?, ?> rawEntry)) {
                throw invalid("inventory " + key + " entries must be objects");
            }
            var map = copyMap(rawEntry);
            if (!(map.get("path") instanceof String path) || path.isEmpty()) {
                throw invalid("inventory " + key + " entry requires path");
            }
            if (unreadable) {
                var unknown = unknownKeys(map, UNREADABLE_KEYS);
                if (!unknown.isEmpty()) {
                    throw new ApiError(
                        ErrorCode.VALIDATION_ERROR,
                        "inventory unreadable entry contains unknown fields",
                        Map.of("unknown", unknown)
                    );
                }
            } else if (
                !(map.get("status") instanceof String status)
                    || status.isEmpty()
            ) {
                throw invalid("inventory " + key + " entry requires status");
            }
            result.add(map);
        }
        return result;
    }

    private static Map<String, Object> validateRuntimeBindings(Object raw) {
        if (!(raw instanceof Map<?, ?> rawMap)) {
            throw invalid("runtime_bindings must be an object or null");
        }
        var map = copyMap(rawMap);
        var unknown = unknownKeys(map, RUNTIME_BINDING_KEYS);
        if (!unknown.isEmpty()) {
            throw new ApiError(
                ErrorCode.VALIDATION_ERROR,
                "runtime_bindings contains unknown fields",
                Map.of("unknown", unknown)
            );
        }
        if (!(map.get("schema_version") instanceof Number version)
            || version.intValue() != 1) {
            throw invalid("runtime_bindings schema_version must be 1");
        }
        if (!(map.get("ok") instanceof Boolean bindingOk)) {
            throw invalid("runtime_bindings ok must be a boolean");
        }
        int referencesCount = nonNegativeInt(
            map.get("references_count"),
            "runtime_bindings references_count must be a non-negative integer"
        );
        var classificationCounts = validateIntMap(
            map.get("classification_counts"),
            "runtime_bindings classification_counts must map strings to non-negative integers"
        );
        var uncovered = mapList(
            map.get("uncovered_references"),
            "runtime_bindings uncovered_references must be a list of objects",
            "runtime_bindings uncovered_references must be a list of objects"
        );
        var references = mapList(
            map.getOrDefault("references", List.of()),
            "runtime_bindings references must be a list of objects",
            "runtime_bindings references must be a list of objects"
        );
        for (var key : List.of("generated_at", "inventory", "source_inventory")) {
            var value = map.get(key);
            if (value != null && !(value instanceof String)) {
                throw invalid(
                    "runtime_bindings " + key + " must be a string or null"
                );
            }
        }
        var selected = new LinkedHashMap<String, Object>();
        selected.put("schema_version", 1);
        selected.put("generated_at", map.get("generated_at"));
        selected.put(
            "inventory",
            map.get("inventory") != null && !String.valueOf(map.get("inventory")).isEmpty()
                ? map.get("inventory")
                : map.get("source_inventory")
        );
        selected.put("references_count", referencesCount);
        selected.put("classification_counts", classificationCounts);
        selected.put("uncovered_references", uncovered);
        selected.put("references", references);
        selected.put("ok", bindingOk);
        return selected;
    }

    private static Map<String, Object> validateSecretScan(Object raw) {
        if (!(raw instanceof Map<?, ?> rawMap)) {
            throw invalid("secret_scan must be an object or null");
        }
        var map = copyMap(rawMap);
        var unknown = unknownKeys(map, SECRET_SCAN_KEYS);
        if (!unknown.isEmpty()) {
            throw new ApiError(
                ErrorCode.VALIDATION_ERROR,
                "secret_scan contains unknown fields",
                Map.of("unknown", unknown)
            );
        }
        if (!(map.get("schema_version") instanceof Number version)
            || version.intValue() != 1) {
            throw invalid("secret_scan schema_version must be 1");
        }
        if (!(map.get("ok") instanceof Boolean scanOk)) {
            throw invalid("secret_scan ok must be a boolean");
        }
        int scannedFiles = nonNegativeInt(
            map.get("scanned_files"),
            "secret_scan scanned_files must be a non-negative integer"
        );
        int findingsCount = nonNegativeInt(
            map.get("findings_count"),
            "secret_scan findings_count must be a non-negative integer"
        );
        if (!(map.get("findings") instanceof List<?> findings)) {
            throw invalid("secret_scan findings must be a list");
        }
        for (var finding : findings) {
            if (!(finding instanceof Map<?, ?> rawFinding)) {
                throw invalid("secret_scan findings entries must be objects");
            }
            var findingMap = copyMap(rawFinding);
            var unknownFinding = unknownKeys(findingMap, SECRET_FINDING_KEYS);
            if (!unknownFinding.isEmpty()) {
                throw new ApiError(
                    ErrorCode.VALIDATION_ERROR,
                    "secret_scan finding contains unknown fields",
                    Map.of("unknown", unknownFinding)
                );
            }
            if (!findingMap.keySet().equals(SECRET_FINDING_KEYS)) {
                throw invalid(
                    "secret_scan finding fields must be exactly path, line, kind, key, severity, fingerprint"
                );
            }
            if (
                !(findingMap.get("path") instanceof String path)
                    || path.isEmpty()
            ) {
                throw invalid("secret_scan finding path is invalid");
            }
            if (!(findingMap.get("line") instanceof Number line) || line.intValue() < 1) {
                throw invalid("secret_scan finding line is invalid");
            }
            for (var key : List.of("kind", "key", "severity", "fingerprint")) {
                if (
                    !(findingMap.get(key) instanceof String text)
                        || text.isEmpty()
                ) {
                    throw invalid(
                        "secret_scan finding " + key + " is invalid"
                    );
                }
            }
        }
        if (!(map.get("unreadable") instanceof List<?> secretUnreadable)) {
            throw invalid("secret_scan unreadable must be a list");
        }
        for (var item : secretUnreadable) {
            if (!(item instanceof Map<?, ?> rawItem)) {
                throw invalid(
                    "secret_scan unreadable entries contain unknown fields"
                );
            }
            var itemMap = copyMap(rawItem);
            if (
                !itemMap.keySet().stream()
                    .allMatch(SECRET_UNREADABLE_KEYS::contains)
            ) {
                throw invalid(
                    "secret_scan unreadable entries contain unknown fields"
                );
            }
            if (
                !(itemMap.get("path") instanceof String path)
                    || path.isEmpty()
            ) {
                throw invalid("secret_scan unreadable path is invalid");
            }
        }
        var countsBySeverity = validateIntMap(
            map.get("counts_by_severity"),
            "secret_scan counts_by_severity must map strings to non-negative integers"
        );
        var countsByKind = validateIntMap(
            map.get("counts_by_kind"),
            "secret_scan counts_by_kind must map strings to non-negative integers"
        );
        var generatedAt = map.get("generated_at");
        if (generatedAt != null && !(generatedAt instanceof String)) {
            throw invalid("secret_scan generated_at must be a string or null");
        }
        var selected = new LinkedHashMap<String, Object>();
        selected.put("schema_version", 1);
        selected.put("generated_at", generatedAt);
        selected.put("scanned_files", scannedFiles);
        selected.put("findings_count", findingsCount);
        selected.put("findings", findings);
        selected.put("unreadable", secretUnreadable);
        selected.put("counts_by_severity", countsBySeverity);
        selected.put("counts_by_kind", countsByKind);
        selected.put("ok", scanOk);
        return selected;
    }

    private static Map<String, Object> validateCounts(
        Object raw,
        String notObjectMessage,
        String badKeyMessage,
        String badValueMessage
    ) {
        if (!(raw instanceof Map<?, ?> rawMap)) {
            throw invalid(notObjectMessage);
        }
        var cleaned = new LinkedHashMap<String, Object>();
        for (var entry : rawMap.entrySet()) {
            if (
                !(entry.getKey() instanceof String key)
                    || key.isEmpty()
            ) {
                throw invalid(badKeyMessage);
            }
            cleaned.put(
                key,
                nonNegativeInt(entry.getValue(), badValueMessage)
            );
        }
        return cleaned;
    }

    private static Map<String, Object> validateIntMap(
        Object raw,
        String message
    ) {
        if (!(raw instanceof Map<?, ?> rawMap)) {
            throw invalid(message);
        }
        var cleaned = new LinkedHashMap<String, Object>();
        for (var entry : rawMap.entrySet()) {
            if (!(entry.getKey() instanceof String key)) {
                throw invalid(message);
            }
            cleaned.put(key, nonNegativeInt(entry.getValue(), message));
        }
        return cleaned;
    }

    private static int nonNegativeInt(Object value, String message) {
        if (
            !(value instanceof Number)
                || value instanceof Boolean
                || isFloatNumber((Number) value)
                || ((Number) value).longValue() < 0
                || ((Number) value).longValue() > Integer.MAX_VALUE
        ) {
            throw invalid(message);
        }
        return ((Number) value).intValue();
    }

    private static boolean isFloatNumber(Number number) {
        return number instanceof Double || number instanceof Float;
    }

    private static List<String> stringList(Object raw, String message) {
        if (!(raw instanceof List<?> list)) {
            throw invalid(message);
        }
        var result = new ArrayList<String>();
        for (var item : list) {
            if (!(item instanceof String text)) {
                throw invalid(message);
            }
            result.add(text);
        }
        return result;
    }

    private static List<Map<String, Object>> mapList(
        Object raw,
        String notListMessage,
        String badItemMessage
    ) {
        if (!(raw instanceof List<?> list)) {
            throw invalid(notListMessage);
        }
        var result = new ArrayList<Map<String, Object>>();
        for (var item : list) {
            if (!(item instanceof Map<?, ?> map)) {
                throw invalid(badItemMessage);
            }
            result.add(copyMap(map));
        }
        return result;
    }

    private static Map<String, Object> copyMap(Map<?, ?> raw) {
        var map = new LinkedHashMap<String, Object>();
        raw.forEach((key, value) -> map.put(String.valueOf(key), value));
        return map;
    }

    private static List<String> unknownKeys(
        Map<String, Object> map,
        Set<String> allowed
    ) {
        var unknown = new TreeSet<String>();
        for (var key : map.keySet()) {
            if (!allowed.contains(key)) {
                unknown.add(key);
            }
        }
        return List.copyOf(unknown);
    }

    private static ApiError invalid(String message) {
        return new ApiError(ErrorCode.VALIDATION_ERROR, message);
    }
}
