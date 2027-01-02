package dev.lanshi.aiops.infrastructure.execution.registry;

import dev.lanshi.aiops.infrastructure.execution.manifest.ManifestScript;
import dev.lanshi.aiops.infrastructure.execution.manifest.ScriptManifestException;
import dev.lanshi.aiops.infrastructure.execution.manifest.ScriptManifestLoader;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Builds the action catalog for a machine-local script manifest, matching the
 * Python action registry's built-in overrides and custom action rules.
 */
public final class ManifestActionCatalog {

    private static final List<String> SCRIPT_ACTION_ORDER = List.of(
        "notify.send",
        "deploy.run",
        "certbot.init",
        "firewall.cloudflare_sync",
        "mihomo.upgrade"
    );
    private static final Set<String> HUMAN_RISK_LEVELS = Set.of(
        "medium",
        "high",
        "critical"
    );

    private ManifestActionCatalog() {}

    public static Map<String, ActionDefinition> build(
        ScriptManifestLoader.LoadedManifest loaded
    ) {
        var definitions = new LinkedHashMap<String, ActionDefinition>();
        for (var definition : DefaultActionRegistry.build().all()) {
            definitions.put(definition.name(), definition);
        }
        var remaining = new LinkedHashMap<>(loaded.scripts());
        for (var actionName : SCRIPT_ACTION_ORDER) {
            var entry = remaining.remove(actionName);
            if (entry == null) {
                continue;
            }
            if (entry.schema() != null || entry.argv() != null) {
                throw new ScriptManifestException(
                    "manifest entry " + actionName
                        + ": built-in action only accepts script/sha256/metadata overrides"
                );
            }
            definitions.put(
                actionName,
                overrideBuiltIn(definitions.get(actionName), entry)
            );
        }
        for (var entry : remaining.values()) {
            if (entry.schema() == null || entry.argv() == null) {
                throw new ScriptManifestException(
                    "manifest entry " + entry.action()
                        + ": custom action requires schema and argv"
                );
            }
            if (definitions.containsKey(entry.action())) {
                throw new IllegalArgumentException(
                    "Action already registered: " + entry.action()
                );
            }
            definitions.put(entry.action(), customAction(entry));
        }
        return Collections.unmodifiableMap(definitions);
    }

    private static ActionDefinition overrideBuiltIn(
        ActionDefinition builtIn,
        ManifestScript entry
    ) {
        var riskLevel = entry.riskLevel() != null
            ? entry.riskLevel()
            : builtIn.riskLevel();
        boolean requiresHuman = entry.requiresHuman() != null
            ? entry.requiresHuman()
            : HUMAN_RISK_LEVELS.contains(riskLevel);
        boolean autoExecute = entry.autoExecute() != null
            ? entry.autoExecute()
            : "low".equals(riskLevel);
        boolean readOnly = entry.readOnly() != null
            ? entry.readOnly()
            : false;
        boolean deduplicate = entry.deduplicate() != null
            ? entry.deduplicate()
            : true;
        var freeTextFields = entry.freeTextFields() != null
            ? Set.copyOf(entry.freeTextFields())
            : builtIn.freeTextFields();
        return new ActionDefinition(
            entry.action(),
            entry.description() != null
                ? entry.description()
                : builtIn.description(),
            builtIn.schema(),
            riskLevel,
            requiresHuman,
            autoExecute,
            readOnly,
            deduplicate,
            entry.timeoutSeconds() != null
                ? entry.timeoutSeconds()
                : builtIn.timeoutSeconds(),
            builtIn.healthCheck(),
            entry.category() != null ? entry.category() : "script",
            entry.reference(),
            entry.rollbackAction(),
            entry.preCheckAction(),
            entry.postCheckAction(),
            builtIn.targets(),
            freeTextFields,
            true,
            null,
            null
        );
    }

    private static ActionDefinition customAction(ManifestScript entry) {
        var riskLevel = entry.riskLevel() != null
            ? entry.riskLevel()
            : "medium";
        boolean requiresHuman = entry.requiresHuman() != null
            ? entry.requiresHuman()
            : HUMAN_RISK_LEVELS.contains(riskLevel);
        boolean autoExecute = entry.autoExecute() != null
            ? entry.autoExecute()
            : "low".equals(riskLevel);
        boolean readOnly = entry.readOnly() != null
            ? entry.readOnly()
            : false;
        boolean deduplicate = entry.deduplicate() != null
            ? entry.deduplicate()
            : true;
        return new ActionDefinition(
            entry.action(),
            entry.description() != null
                ? entry.description()
                : "Manifest-managed script " + entry.reference(),
            entry.schema(),
            riskLevel,
            requiresHuman,
            autoExecute,
            readOnly,
            deduplicate,
            entry.timeoutSeconds() != null
                ? entry.timeoutSeconds()
                : 30.0,
            false,
            entry.category() != null ? entry.category() : "script",
            entry.reference(),
            entry.rollbackAction(),
            entry.preCheckAction(),
            entry.postCheckAction(),
            null,
            entry.freeTextFields() == null
                ? Set.of()
                : Set.copyOf(entry.freeTextFields()),
            false,
            null,
            null
        );
    }
}
