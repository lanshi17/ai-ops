package dev.lanshi.aiops.infrastructure.script;

import dev.lanshi.aiops.infrastructure.execution.manifest.ScriptPathExpander;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import org.yaml.snakeyaml.error.YAMLException;

/**
 * Loads and validates inventory exclusion policy YAML.
 */
public final class InventoryPolicyLoader {

    private InventoryPolicyLoader() {}

    public static InventoryPolicy load(Path policyPath) {
        var path = ScriptPathExpander
            .expandUserPath(policyPath)
            .toAbsolutePath()
            .normalize();
        String raw;
        try {
            raw = Files.readString(path, StandardCharsets.UTF_8);
        } catch (IOException exception) {
            throw new InventoryPolicyException(
                "unable to read inventory policy " + path + ": "
                    + exception.getMessage(),
                exception
            );
        }
        Object document;
        try {
            document = new Yaml(new SafeConstructor(new LoaderOptions()))
                .load(raw);
        } catch (YAMLException exception) {
            throw new InventoryPolicyException(
                "inventory policy is not valid YAML: "
                    + exception.getMessage(),
                exception
            );
        }
        if (
            !(document instanceof Map<?, ?> root)
                || !(root.get("schema_version") instanceof Number version)
                || version.doubleValue() != 1.0
        ) {
            throw new InventoryPolicyException(
                "inventory policy schema_version must be 1"
            );
        }
        return new InventoryPolicy(
            path,
            parseEntries(root.get("exclude"), "inventory policy")
        );
    }

    public static List<InventoryPolicyRule> parseEntries(
        Object rawEntries,
        String label
    ) {
        if (!(rawEntries instanceof List<?> entries)) {
            throw new InventoryPolicyException(
                label + " exclude must be a list"
            );
        }
        var rules = new ArrayList<InventoryPolicyRule>();
        for (int index = 0; index < entries.size(); index++) {
            if (!(entries.get(index) instanceof Map<?, ?> entry)) {
                throw new InventoryPolicyException(
                    label + " entry #" + index + " must be an object"
                );
            }
            var pattern = entry.get("pattern");
            if (
                !(pattern instanceof String patternText)
                    || patternText.isBlank()
            ) {
                throw new InventoryPolicyException(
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
                throw new InventoryPolicyException(
                    label + " entry #" + index
                        + " category must be a non-empty string"
                );
            }
            var reason = entry.containsKey("reason")
                ? entry.get("reason")
                : "";
            if (!(reason instanceof String reasonText)) {
                throw new InventoryPolicyException(
                    label + " entry #" + index
                        + " reason must be a string"
                );
            }
            rules.add(
                new InventoryPolicyRule(
                    ScriptPathExpander.expandUser(patternText),
                    categoryText,
                    reasonText
                )
            );
        }
        return List.copyOf(rules);
    }
}
