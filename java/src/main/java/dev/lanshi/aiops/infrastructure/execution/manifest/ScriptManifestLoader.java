package dev.lanshi.aiops.infrastructure.execution.manifest;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.regex.Pattern;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import org.yaml.snakeyaml.error.YAMLException;

/**
 * Reads machine-local script manifests and returns validated immutable models.
 */
public final class ScriptManifestLoader {

    private static final Pattern ACTION_NAME = Pattern.compile(
        "^[a-z][a-z0-9_.-]{0,63}$"
    );
    private static final Pattern SHA256 = Pattern.compile(
        "^[0-9a-fA-F]{64}$"
    );
    private static final List<String> RISK_LEVELS = List.of(
        "low",
        "medium",
        "high",
        "critical"
    );
    private static final int MAX_ROOTS = 256;

    public record LoadedManifest(
        Path path,
        Map<String, ManifestScript> scripts
    ) {

        public LoadedManifest {
            scripts = Collections.unmodifiableMap(
                new LinkedHashMap<>(scripts)
            );
        }
    }

    private ScriptManifestLoader() {}

    public static LoadedManifest load(Path manifestPath) {
        var path = resolveManifestPath(manifestPath);
        var document = loadDocument(path);
        return new LoadedManifest(
            path,
            parseScripts(document, path.getParent())
        );
    }

    public static List<Path> loadRoots(Path manifestPath) {
        var path = resolveManifestPath(manifestPath);
        var document = loadDocument(path);
        return parseRoots(document.get("roots"), path.getParent(), "script manifest");
    }

    public static List<Path> parseRoots(
        Object rawRoots,
        Path baseDir,
        String label
    ) {
        if (rawRoots == null) {
            return List.of();
        }
        if (!(rawRoots instanceof List<?> roots)) {
            throw new ScriptManifestException(
                label + " roots must be a list of paths"
            );
        }
        var resolved = new ArrayList<Path>();
        for (var rawRoot : roots) {
            if (!(rawRoot instanceof String root) || root.isBlank()) {
                throw new ScriptManifestException(
                    label + " roots entries must be non-empty strings"
                );
            }
            var expanded = ScriptPathExpander.expandPath(root, baseDir);
            if (!resolved.contains(expanded)) {
                resolved.add(expanded);
            }
        }
        if (resolved.size() > MAX_ROOTS) {
            throw new ScriptManifestException(
                label + " roots may contain at most " + MAX_ROOTS + " entries"
            );
        }
        return List.copyOf(resolved);
    }

    private static Path resolveManifestPath(Path manifestPath) {
        return ScriptPathExpander
            .expandUserPath(manifestPath)
            .toAbsolutePath()
            .normalize();
    }

    private static Map<String, Object> loadDocument(Path path) {
        String rawText;
        try {
            rawText = Files.readString(path, StandardCharsets.UTF_8);
        } catch (IOException exception) {
            throw new ScriptManifestException(
                "unable to read script manifest " + path + ": " + exception.getMessage(),
                exception
            );
        }
        Object document;
        try {
            document = new Yaml(new SafeConstructor(new LoaderOptions()))
                .load(rawText);
        } catch (YAMLException exception) {
            throw new ScriptManifestException(
                "script manifest is not valid YAML: " + exception.getMessage(),
                exception
            );
        }
        if (!(document instanceof Map<?, ?> rawDocument)) {
            throw new ScriptManifestException(
                "script manifest root must be an object"
            );
        }
        var result = new LinkedHashMap<String, Object>();
        rawDocument.forEach((key, value) ->
            result.put(String.valueOf(key), value)
        );
        if (!(result.get("schema_version") instanceof Number version)
            || version.doubleValue() != 1.0) {
            throw new ScriptManifestException(
                "script manifest schema_version must be 1"
            );
        }
        return result;
    }

    private static Map<String, ManifestScript> parseScripts(
        Map<String, Object> document,
        Path baseDir
    ) {
        return parseScriptEntries(document.get("scripts"), baseDir);
    }

    public static Map<String, ManifestScript> parseScriptEntries(
        Object rawEntries,
        Path baseDir
    ) {
        if (!(rawEntries instanceof List<?> entries)) {
            throw new ScriptManifestException(
                "script manifest scripts must be a list"
            );
        }
        var manifest = new LinkedHashMap<String, ManifestScript>();
        for (int index = 0; index < entries.size(); index++) {
            if (!(entries.get(index) instanceof Map<?, ?> rawEntry)) {
                throw new ScriptManifestException(
                    "manifest entry #" + index + " must be an object"
                );
            }
            var entry = stringKeyed(rawEntry);
            var action = entry.get("action");
            if (
                !(action instanceof String actionName)
                    || !ACTION_NAME.matcher(actionName).matches()
            ) {
                throw new ScriptManifestException(
                    "manifest entry #" + index + ": invalid action name"
                );
            }
            if (manifest.containsKey(actionName)) {
                throw new ScriptManifestException(
                    "duplicate action in script manifest: " + actionName
                );
            }
            var scriptPath = ScriptPathExpander.expandPath(
                entry.get("script"),
                baseDir
            );
            var reference = firstTruthy(
                entry.get("reference"),
                entry.get("source"),
                scriptPath.getFileName().toString()
            );
            if (
                !(reference instanceof String referenceText)
                    || referenceText.isBlank()
            ) {
                throw new ScriptManifestException(
                    "manifest entry " + actionName
                        + ": reference must be a string"
                );
            }
            String sha256 = null;
            if (entry.get("sha256") != null) {
                if (
                    !(entry.get("sha256") instanceof String sha)
                        || !SHA256.matcher(sha).matches()
                ) {
                    throw new ScriptManifestException(
                        "manifest entry " + actionName
                            + ": sha256 must be 64 hex characters"
                    );
                }
                sha256 = sha.toLowerCase(java.util.Locale.ROOT);
            }
            Double timeoutSeconds = null;
            if (entry.get("timeout_seconds") != null) {
                if (
                    entry.get("timeout_seconds") instanceof Boolean
                        || !(entry.get("timeout_seconds") instanceof Number timeout)
                        || timeout.doubleValue() <= 0
                ) {
                    throw new ScriptManifestException(
                        "manifest entry " + actionName
                            + ": timeout_seconds must be positive"
                    );
                }
                timeoutSeconds = timeout.doubleValue();
            }
            String riskLevel = optionalText(entry, "risk_level", actionName);
            if (riskLevel != null && !RISK_LEVELS.contains(riskLevel)) {
                throw new ScriptManifestException(
                    "manifest entry " + actionName + ": invalid risk_level"
                );
            }
            var description = optionalText(entry, "description", actionName);
            var source = optionalText(entry, "source", actionName);
            var category = optionalText(entry, "category", actionName);
            List<String> freeTextFields = null;
            if (entry.get("free_text_fields") != null) {
                if (!(entry.get("free_text_fields") instanceof List<?> fields)) {
                    throw new ScriptManifestException(
                        "manifest entry " + actionName
                            + ": free_text_fields must be a list of strings"
                    );
                }
                var values = new ArrayList<String>();
                for (var field : fields) {
                    if (!(field instanceof String text) || text.isEmpty()) {
                        throw new ScriptManifestException(
                            "manifest entry " + actionName
                                + ": free_text_fields must be a list of strings"
                        );
                    }
                    values.add(text);
                }
                freeTextFields = List.copyOf(values);
            }
            Map<String, Object> schema = null;
            if (entry.get("schema") != null) {
                if (!(entry.get("schema") instanceof Map<?, ?> rawSchema)) {
                    throw new ScriptManifestException(
                        "manifest entry " + actionName
                            + ": schema must an object"
                    );
                }
                var parsedSchema = new LinkedHashMap<String, Object>();
                rawSchema.forEach((key, value) ->
                    parsedSchema.put(
                        String.valueOf(key),
                        normalizeYamlValue(value)
                    )
                );
                schema = parsedSchema;
            }
            List<ManifestArgvItem> argv = null;
            if (entry.get("argv") != null) {
                if (!(entry.get("argv") instanceof List<?> items)) {
                    throw new ScriptManifestException(
                        "manifest entry " + actionName
                            + ": argv must be a list"
                    );
                }
                var parsedItems = new ArrayList<ManifestArgvItem>();
                for (var item : items) {
                    parsedItems.add(parseArgvItem(item, actionName));
                }
                argv = List.copyOf(parsedItems);
            }
            var rollbackAction = optionalActionName(
                entry,
                "rollback_action",
                actionName
            );
            var preCheckAction = optionalActionName(
                entry,
                "pre_check_action",
                actionName
            );
            var postCheckAction = optionalActionName(
                entry,
                "post_check_action",
                actionName
            );
            manifest.put(
                actionName,
                new ManifestScript(
                    actionName,
                    scriptPath,
                    referenceText,
                    sha256,
                    source,
                    category,
                    description,
                    timeoutSeconds,
                    riskLevel,
                    optionalBool(entry, "requires_human", actionName),
                    optionalBool(entry, "auto_execute", actionName),
                    optionalBool(entry, "read_only", actionName),
                    optionalBool(entry, "deduplicate", actionName),
                    freeTextFields,
                    schema,
                    argv,
                    rollbackAction,
                    preCheckAction,
                    postCheckAction
                )
            );
        }
        return manifest;
    }

    private static ManifestArgvItem parseArgvItem(
        Object item,
        String actionName
    ) {
        if (item instanceof String text) {
            if (text.isEmpty() || text.indexOf('\0') >= 0) {
                throw new ScriptManifestException(
                    "manifest entry " + actionName
                        + ": argv string is invalid"
                );
            }
            return new ManifestArgvItem.Literal(text);
        }
        if (!(item instanceof Map<?, ?> rawItem)) {
            throw new ScriptManifestException(
                "manifest entry " + actionName
                    + ": argv item must be a string or object"
            );
        }
        var itemMap = stringKeyed(rawItem);
        var allowed = List.of("param", "flag", "when");
        var extra = new TreeSet<String>();
        for (var key : itemMap.keySet()) {
            if (!allowed.contains(key)) {
                extra.add(key);
            }
        }
        if (!extra.isEmpty()) {
            throw new ScriptManifestException(
                "manifest entry " + actionName
                    + ": unsupported argv keys: "
                    + String.join(", ", extra)
            );
        }
        var param = itemMap.get("param");
        var flag = itemMap.get("flag");
        var condition = itemMap.get("when");
        if (
            param != null
                && (!(param instanceof String paramText) || paramText.isEmpty())
        ) {
            throw new ScriptManifestException(
                "manifest entry " + actionName
                    + ": argv param must be a string"
            );
        }
        if (
            flag != null
                && (
                    !(flag instanceof String flagText)
                        || flagText.isEmpty()
                        || flagText.indexOf('\0') >= 0
                )
        ) {
            throw new ScriptManifestException(
                "manifest entry " + actionName
                    + ": argv flag must be a string"
            );
        }
        if (
            condition != null
                && (
                    !(condition instanceof String conditionText)
                        || conditionText.isEmpty()
                )
        ) {
            throw new ScriptManifestException(
                "manifest entry " + actionName
                    + ": argv when must be a string"
            );
        }
        if (condition != null && param != null) {
            throw new ScriptManifestException(
                "manifest entry " + actionName
                    + ": argv item cannot combine when and param"
            );
        }
        if (condition == null && param == null) {
            throw new ScriptManifestException(
                "manifest entry " + actionName
                    + ": argv object requires param or when"
            );
        }
        if (condition != null && !(flag instanceof String)) {
            throw new ScriptManifestException(
                "manifest entry " + actionName
                    + ": argv when requires flag"
            );
        }
        return new ManifestArgvItem.Argument(
            param == null ? null : (String) param,
            flag == null ? null : (String) flag,
            condition == null ? null : (String) condition
        );
    }

    private static Boolean optionalBool(
        Map<String, Object> entry,
        String key,
        String actionName
    ) {
        var value = entry.get(key);
        if (value == null) {
            return null;
        }
        if (!(value instanceof Boolean bool)) {
            throw new ScriptManifestException(
                "manifest entry " + actionName + ": " + key
                    + " must be a boolean"
            );
        }
        return bool;
    }

    private static String optionalText(
        Map<String, Object> entry,
        String key,
        String actionName
    ) {
        var value = entry.get(key);
        if (value == null) {
            return null;
        }
        if (!(value instanceof String text)) {
            throw new ScriptManifestException(
                "manifest entry " + actionName + ": " + key
                    + " must be a string"
            );
        }
        return text;
    }

    private static String optionalActionName(
        Map<String, Object> entry,
        String key,
        String actionName
    ) {
        var value = entry.get(key);
        if (value == null) {
            return null;
        }
        if (
            !(value instanceof String text)
                || !ACTION_NAME.matcher(text).matches()
        ) {
            throw new ScriptManifestException(
                "manifest entry " + actionName + ": " + key
                    + " must be a valid action name"
            );
        }
        return text;
    }

    private static Object firstTruthy(Object... values) {
        for (var value : values) {
            if (value instanceof String text && text.isEmpty()) {
                continue;
            }
            if (value != null) {
                return value;
            }
        }
        return null;
    }

    private static Map<String, Object> stringKeyed(Map<?, ?> raw) {
        var result = new LinkedHashMap<String, Object>();
        raw.forEach((key, value) ->
            result.put(String.valueOf(key), value)
        );
        return result;
    }

    private static Object normalizeYamlValue(Object value) {
        if (value instanceof Map<?, ?> map) {
            var result = new LinkedHashMap<String, Object>();
            map.forEach((key, item) ->
                result.put(String.valueOf(key), normalizeYamlValue(item))
            );
            return result;
        }
        if (value instanceof List<?> list) {
            return list.stream()
                .map(ScriptManifestLoader::normalizeYamlValue)
                .toList();
        }
        return value;
    }
}
