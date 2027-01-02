package dev.lanshi.aiops.infrastructure.execution.manifest;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import org.yaml.snakeyaml.error.YAMLException;

/**
 * Loads the unified host catalog format that combines manifest and policy
 * declarations in one deployment file.
 */
public final class HostCatalogLoader {

    private static final Set<String> CATALOG_KEYS = Set.of(
        "schema_version",
        "roots",
        "actions",
        "scripts",
        "ignored",
        "exclude",
        "version",
        "metadata"
    );

    private HostCatalogLoader() {}

    public static HostCatalog load(Path catalogPath) {
        var path = ScriptPathExpander
            .expandUserPath(catalogPath)
            .toAbsolutePath()
            .normalize();
        String raw;
        try {
            raw = Files.readString(path, StandardCharsets.UTF_8);
        } catch (IOException exception) {
            throw new ScriptManifestException(
                "unable to read host catalog " + path + ": "
                    + exception.getMessage(),
                exception
            );
        }
        Object document;
        try {
            document = new Yaml(new SafeConstructor(new LoaderOptions()))
                .load(raw);
        } catch (YAMLException exception) {
            throw new ScriptManifestException(
                "host catalog is not valid YAML: " + exception.getMessage(),
                exception
            );
        }
        if (!(document instanceof Map<?, ?> rawDocument)) {
            throw new ScriptManifestException(
                "host catalog root must be an object"
            );
        }
        var root = new LinkedHashMap<String, Object>();
        rawDocument.forEach((key, value) ->
            root.put(String.valueOf(key), value)
        );
        if (
            !(root.get("schema_version") instanceof Number version)
                || version.doubleValue() != 1.0
        ) {
            throw new ScriptManifestException(
                "host catalog schema_version must be 1"
            );
        }
        var unknown = new TreeSet<String>();
        for (var key : root.keySet()) {
            if (!CATALOG_KEYS.contains(key)) {
                unknown.add(key);
            }
        }
        if (!unknown.isEmpty()) {
            throw new ScriptManifestException(
                "host catalog contains unknown fields: "
                    + String.join(", ", unknown)
            );
        }
        if (root.containsKey("actions") && root.containsKey("scripts")) {
            throw new ScriptManifestException(
                "host catalog must not define both actions and scripts"
            );
        }
        if (root.containsKey("ignored") && root.containsKey("exclude")) {
            throw new ScriptManifestException(
                "host catalog must not define both ignored and exclude"
            );
        }
        Object rawActions;
        if (root.containsKey("actions")) {
            rawActions = root.get("actions");
        } else if (root.containsKey("scripts")) {
            rawActions = root.get("scripts");
        } else {
            rawActions = List.of();
        }
        var actions = ScriptManifestLoader.parseScriptEntries(
            rawActions,
            path.getParent()
        );
        var roots = ScriptManifestLoader.parseRoots(
            root.get("roots"),
            path.getParent(),
            "host catalog"
        );
        Object rawIgnored;
        if (root.containsKey("ignored")) {
            rawIgnored = root.get("ignored");
        } else if (root.containsKey("exclude")) {
            rawIgnored = root.get("exclude");
        } else {
            rawIgnored = List.of();
        }
        if (rawIgnored == null) {
            rawIgnored = List.of();
        }
        var ignored = parseIgnoredRules(rawIgnored, "host catalog");
        return new HostCatalog(path, roots, actions, ignored);
    }

    private static List<HostCatalog.IgnoredRule> parseIgnoredRules(
        Object rawEntries,
        String label
    ) {
        if (!(rawEntries instanceof List<?> entries)) {
            throw new ScriptManifestException(
                label + " exclude must be a list"
            );
        }
        var rules = new ArrayList<HostCatalog.IgnoredRule>();
        for (int index = 0; index < entries.size(); index++) {
            if (!(entries.get(index) instanceof Map<?, ?> entry)) {
                throw new ScriptManifestException(
                    label + " entry #" + index + " must be an object"
                );
            }
            var pattern = entry.get("pattern");
            if (!(pattern instanceof String patternText) || patternText.isBlank()) {
                throw new ScriptManifestException(
                    label + " entry #" + index
                        + " pattern must be a non-empty string"
                );
            }
            var category = entry.containsKey("category")
                ? entry.get("category")
                : "ignored";
            if (
                !(category instanceof String categoryText)
                    || categoryText.isBlank()
            ) {
                throw new ScriptManifestException(
                    label + " entry #" + index
                        + " category must be a non-empty string"
                );
            }
            var reason = entry.containsKey("reason")
                ? entry.get("reason")
                : "";
            if (!(reason instanceof String reasonText)) {
                throw new ScriptManifestException(
                    label + " entry #" + index
                        + " reason must be a string"
                );
            }
            rules.add(
                new HostCatalog.IgnoredRule(
                    ScriptPathExpander.expandUser(patternText),
                    categoryText,
                    reasonText
                )
            );
        }
        return rules;
    }
}
