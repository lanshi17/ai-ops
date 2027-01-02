package dev.lanshi.aiops.application.machines;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;

/**
 * Inventory report diff computation (scripts, manifest, action catalog,
 * counts, runtime/secret scan flags) mirrored from the Python baseline.
 */
public final class InventoryDiff {

    private static final List<String> SCRIPT_DIFF_FIELDS = List.of(
        "status",
        "policy_category",
        "policy_reason",
        "sha256",
        "duplicate_count",
        "executable"
    );
    private static final List<String> MANIFEST_DIFF_FIELDS = List.of(
        "status",
        "expected_sha256",
        "actual_sha256",
        "reference",
        "source",
        "category",
        "path"
    );

    private InventoryDiff() {}

    public static Map<String, Object> compute(
        Map<String, Object> previous,
        Map<String, Object> current
    ) {
        var result = new LinkedHashMap<String, Object>();
        result.put("available", previous != null);
        result.put("first_report", previous == null);
        result.put("changed", false);
        result.put("scripts_added", List.of());
        result.put("scripts_removed", List.of());
        result.put("scripts_status_changed", List.of());
        result.put("scripts_metadata_changed", List.of());
        result.put("manifest_added", List.of());
        result.put("manifest_removed", List.of());
        result.put("manifest_changed", List.of());
        result.put("action_catalog_added", List.of());
        result.put("action_catalog_removed", List.of());
        result.put("action_catalog_changed", List.of());
        result.put("counts_changes", List.of());
        result.put("runtime_ok_changed", false);
        result.put("masked_scan_ok_changed", false);
        if (previous == null) {
            result.put(
                "summary",
                summary(
                    false,
                    true,
                    false,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    false,
                    false
                )
            );
            return result;
        }
        var prevScripts = fieldMap(
            previous,
            "scripts",
            "path",
            SCRIPT_DIFF_FIELDS
        );
        var curScripts = fieldMap(
            current,
            "scripts",
            "path",
            SCRIPT_DIFF_FIELDS
        );
        var scriptsAdded = difference(curScripts.keySet(), prevScripts.keySet());
        var scriptsRemoved = difference(prevScripts.keySet(), curScripts.keySet());
        var scriptsStatusChanged = new ArrayList<Map<String, Object>>();
        var scriptsMetadataChanged = new ArrayList<Map<String, Object>>();
        for (var path : intersectionSorted(prevScripts.keySet(), curScripts.keySet())) {
            var oldStatus = prevScripts.get(path).get("status");
            var newStatus = curScripts.get(path).get("status");
            if (!Objects.equals(oldStatus, newStatus)) {
                scriptsStatusChanged.add(
                    mapOf("path", path, "from", oldStatus, "to", newStatus)
                );
            }
            var changed = describeChange(
                prevScripts.get(path),
                curScripts.get(path),
                SCRIPT_DIFF_FIELDS.stream()
                    .filter(field -> !field.equals("status"))
                    .toList()
            );
            if (changed != null) {
                var entry = new LinkedHashMap<String, Object>();
                entry.put("path", path);
                entry.putAll(changed);
                scriptsMetadataChanged.add(entry);
            }
        }
        var prevManifest = fieldMap(
            previous,
            "manifest_scripts",
            "action",
            MANIFEST_DIFF_FIELDS
        );
        var curManifest = fieldMap(
            current,
            "manifest_scripts",
            "action",
            MANIFEST_DIFF_FIELDS
        );
        var manifestAdded = difference(curManifest.keySet(), prevManifest.keySet());
        var manifestRemoved = difference(prevManifest.keySet(), curManifest.keySet());
        var manifestChanged = new ArrayList<Map<String, Object>>();
        for (var action : intersectionSorted(prevManifest.keySet(), curManifest.keySet())) {
            var changed = describeChange(
                prevManifest.get(action),
                curManifest.get(action),
                MANIFEST_DIFF_FIELDS
            );
            if (changed != null) {
                var entry = new LinkedHashMap<String, Object>();
                entry.put("action", action);
                entry.putAll(changed);
                manifestChanged.add(entry);
            }
        }
        var prevCatalog = catalogMap(previous);
        var curCatalog = catalogMap(current);
        var catalogAdded = difference(curCatalog.keySet(), prevCatalog.keySet());
        var catalogRemoved = difference(prevCatalog.keySet(), curCatalog.keySet());
        var catalogChanged = new ArrayList<Map<String, Object>>();
        for (var name : intersectionSorted(prevCatalog.keySet(), curCatalog.keySet())) {
            var oldItem = prevCatalog.get(name);
            var newItem = curCatalog.get(name);
            var union = new TreeSet<String>();
            union.addAll(oldItem.keySet());
            union.addAll(newItem.keySet());
            var changedFields = union.stream()
                .filter(key -> !Objects.equals(oldItem.get(key), newItem.get(key)))
                .sorted()
                .toList();
            if (!changedFields.isEmpty()) {
                catalogChanged.add(
                    mapOf("name", name, "changed_fields", changedFields)
                );
            }
        }
        var prevCounts = previous.get("counts") instanceof Map<?, ?> map
            ? stringMap(map)
            : Map.<String, Object>of();
        var curCounts = current.get("counts") instanceof Map<?, ?> map
            ? stringMap(map)
            : Map.<String, Object>of();
        var countKeys = new TreeSet<String>();
        countKeys.addAll(prevCounts.keySet());
        countKeys.addAll(curCounts.keySet());
        var countsChanges = new ArrayList<Map<String, Object>>();
        for (var key : countKeys) {
            if (!Objects.equals(prevCounts.get(key), curCounts.get(key))) {
                countsChanges.add(
                    mapOf(
                        "key",
                        key,
                        "from",
                        prevCounts.get(key),
                        "to",
                        curCounts.get(key)
                    )
                );
            }
        }
        boolean runtimeChanged = !Objects.equals(
            previous.get("runtime_ok"),
            current.get("runtime_ok")
        );
        boolean maskedChanged = !Objects.equals(
            previous.get("secret_ok"),
            current.get("secret_ok")
        );
        boolean changed =
            !scriptsAdded.isEmpty()
                || !scriptsRemoved.isEmpty()
                || !scriptsStatusChanged.isEmpty()
                || !scriptsMetadataChanged.isEmpty()
                || !manifestAdded.isEmpty()
                || !manifestRemoved.isEmpty()
                || !manifestChanged.isEmpty()
                || !catalogAdded.isEmpty()
                || !catalogRemoved.isEmpty()
                || !catalogChanged.isEmpty()
                || !countsChanges.isEmpty()
                || runtimeChanged
                || maskedChanged;
        result.put("available", true);
        result.put("first_report", false);
        result.put("changed", changed);
        result.put("scripts_added", scriptsAdded);
        result.put("scripts_removed", scriptsRemoved);
        result.put("scripts_status_changed", scriptsStatusChanged);
        result.put("scripts_metadata_changed", scriptsMetadataChanged);
        result.put("manifest_added", manifestAdded);
        result.put("manifest_removed", manifestRemoved);
        result.put("manifest_changed", manifestChanged);
        result.put("action_catalog_added", catalogAdded);
        result.put("action_catalog_removed", catalogRemoved);
        result.put("action_catalog_changed", catalogChanged);
        result.put("counts_changes", countsChanges);
        result.put("runtime_ok_changed", runtimeChanged);
        result.put("masked_scan_ok_changed", maskedChanged);
        result.put(
            "summary",
            summary(
                true,
                false,
                changed,
                scriptsAdded.size(),
                scriptsRemoved.size(),
                scriptsStatusChanged.size(),
                scriptsMetadataChanged.size(),
                manifestAdded.size(),
                manifestRemoved.size(),
                manifestChanged.size(),
                catalogAdded.size(),
                catalogRemoved.size(),
                catalogChanged.size(),
                countsChanges.size(),
                runtimeChanged,
                maskedChanged
            )
        );
        return result;
    }

    private static Map<String, Object> summary(
        boolean available,
        boolean firstReport,
        boolean changed,
        int scriptsAdded,
        int scriptsRemoved,
        int scriptsStatusChanged,
        int scriptsMetadataChanged,
        int manifestAdded,
        int manifestRemoved,
        int manifestChanged,
        int catalogAdded,
        int catalogRemoved,
        int catalogChanged,
        int countsChanges,
        boolean runtimeChanged,
        boolean maskedChanged
    ) {
        var map = new LinkedHashMap<String, Object>();
        map.put("available", available);
        map.put("first_report", firstReport);
        map.put("changed", changed);
        map.put("scripts_added", scriptsAdded);
        map.put("scripts_removed", scriptsRemoved);
        map.put("scripts_status_changed", scriptsStatusChanged);
        map.put("scripts_metadata_changed", scriptsMetadataChanged);
        map.put("manifest_added", manifestAdded);
        map.put("manifest_removed", manifestRemoved);
        map.put("manifest_changed", manifestChanged);
        map.put("action_catalog_added", catalogAdded);
        map.put("action_catalog_removed", catalogRemoved);
        map.put("action_catalog_changed", catalogChanged);
        map.put("counts_changes", countsChanges);
        map.put("runtime_ok_changed", runtimeChanged);
        map.put("masked_scan_ok_changed", maskedChanged);
        return map;
    }

    private static Map<String, Map<String, Object>> fieldMap(
        Map<String, Object> report,
        String listKey,
        String idKey,
        List<String> fields
    ) {
        var result = new LinkedHashMap<String, Map<String, Object>>();
        if (!(report.get(listKey) instanceof List<?> list)) {
            return result;
        }
        for (var item : list) {
            if (!(item instanceof Map<?, ?> raw)) {
                continue;
            }
            var map = stringMap(raw);
            var id = map.get(idKey);
            if (id == null || String.valueOf(id).isEmpty()) {
                continue;
            }
            var selected = new LinkedHashMap<String, Object>();
            for (var field : fields) {
                selected.put(field, map.get(field));
            }
            result.put(String.valueOf(id), selected);
        }
        return result;
    }

    private static Map<String, Object> describeChange(
        Map<String, Object> previous,
        Map<String, Object> current,
        List<String> fields
    ) {
        var changed = fields.stream()
            .filter(field ->
                !Objects.equals(previous.get(field), current.get(field))
            )
            .toList();
        if (changed.isEmpty()) {
            return null;
        }
        var from = new LinkedHashMap<String, Object>();
        var to = new LinkedHashMap<String, Object>();
        for (var field : changed) {
            from.put(field, previous.get(field));
            to.put(field, current.get(field));
        }
        var result = new LinkedHashMap<String, Object>();
        result.put("fields", changed);
        result.put("from", from);
        result.put("to", to);
        return result;
    }

    private static Map<String, Map<String, Object>> catalogMap(
        Map<String, Object> report
    ) {
        var result = new LinkedHashMap<String, Map<String, Object>>();
        if (!(report.get("action_catalog") instanceof List<?> list)) {
            return result;
        }
        for (var item : list) {
            if (!(item instanceof Map<?, ?> raw)) {
                continue;
            }
            var map = stringMap(raw);
            var name = map.get("name");
            if (name == null || String.valueOf(name).isEmpty()) {
                continue;
            }
            map.remove("machine_id");
            result.put(String.valueOf(name), map);
        }
        return result;
    }

    private static List<String> difference(
        Set<String> left,
        Set<String> right
    ) {
        var result = new ArrayList<String>();
        for (var item : left) {
            if (!right.contains(item)) {
                result.add(item);
            }
        }
        result.sort(String::compareTo);
        return List.copyOf(result);
    }

    private static List<String> intersectionSorted(
        Set<String> left,
        Set<String> right
    ) {
        var result = new ArrayList<String>();
        for (var item : left) {
            if (right.contains(item)) {
                result.add(item);
            }
        }
        result.sort(String::compareTo);
        return result;
    }

    private static Map<String, Object> stringMap(Map<?, ?> raw) {
        var map = new LinkedHashMap<String, Object>();
        raw.forEach((key, value) -> map.put(String.valueOf(key), value));
        return map;
    }

    private static Map<String, Object> mapOf(Object... pairs) {
        var map = new LinkedHashMap<String, Object>();
        for (int index = 0; index < pairs.length; index += 2) {
            map.put(String.valueOf(pairs[index]), pairs[index + 1]);
        }
        return map;
    }
}
