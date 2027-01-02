package dev.lanshi.aiops.infrastructure.execution.action_wrapper;

import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.execution.manifest.HostCatalogLoader;
import dev.lanshi.aiops.infrastructure.execution.manifest.ScriptManifestLoader;
import dev.lanshi.aiops.infrastructure.execution.registry.ActionDefinition;
import dev.lanshi.aiops.infrastructure.execution.registry.DefaultActionRegistry;
import dev.lanshi.aiops.infrastructure.execution.registry.ManifestActionCatalog;
import java.nio.file.Path;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Loads the effective global action catalog from deployment configuration.
 */
public final class ActionCatalogLoader {

    private ActionCatalogLoader() {}

    public static Map<String, ActionDefinition> load(Settings settings) {
        if (notBlank(settings.hostCatalog())) {
            var catalog = HostCatalogLoader.load(
                Path.of(settings.hostCatalog())
            );
            return ManifestActionCatalog.build(
                new ScriptManifestLoader.LoadedManifest(
                    catalog.sourcePath(),
                    catalog.actions()
                )
            );
        }
        if (notBlank(settings.scriptManifest())) {
            return ManifestActionCatalog.build(
                ScriptManifestLoader.load(
                    Path.of(settings.scriptManifest())
                )
            );
        }
        var result = new LinkedHashMap<String, ActionDefinition>();
        for (var definition : DefaultActionRegistry.build().all()) {
            result.put(definition.name(), definition);
        }
        return Collections.unmodifiableMap(result);
    }

    static boolean notBlank(String value) {
        return value != null && !value.isBlank();
    }
}
