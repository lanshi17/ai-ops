package dev.lanshi.aiops.infrastructure.execution.action_wrapper;

import dev.lanshi.aiops.infrastructure.config.MachineDefinition;
import dev.lanshi.aiops.infrastructure.config.MachineRegistry;
import dev.lanshi.aiops.infrastructure.config.MachineRegistryLoader;
import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.execution.manifest.HostCatalogLoader;
import dev.lanshi.aiops.infrastructure.execution.manifest.ManifestScript;
import dev.lanshi.aiops.infrastructure.execution.manifest.ScriptManifestLoader;
import dev.lanshi.aiops.infrastructure.execution.registry.ActionDefinition;
import dev.lanshi.aiops.infrastructure.execution.registry.ManifestActionCatalog;
import java.nio.file.Path;
import java.util.Collections;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Resolves target aliases and per-machine script manifests for Action Wrapper
 * validation and execution.
 */
public final class MachineActionRouter {

    public record MachineRouting(
        MachineDefinition machine,
        Map<String, ActionDefinition> definitions,
        Set<String> actions
    ) {

        public MachineRouting {
            definitions = Collections.unmodifiableMap(
                new LinkedHashMap<>(definitions)
            );
            actions = Set.copyOf(actions);
        }
    }

    private final MachineRegistry config;
    private final Map<String, MachineRouting> routings;
    private final ActionDefinitionEnricher enricher;

    public MachineActionRouter(Settings settings) {
        this(settings, null);
    }

    public MachineActionRouter(
        Settings settings,
        ActionDefinitionEnricher enricher
    ) {
        this.enricher = enricher;
        if (ActionCatalogLoader.notBlank(settings.machineRegistry())) {
            this.config = MachineRegistryLoader.load(
                Path.of(settings.machineRegistry())
            );
        } else {
            this.config = new MachineRegistry(java.util.List.of());
        }
        var routes = new LinkedHashMap<String, MachineRouting>();
        for (var machine : config.machines()) {
            if (!machine.enabled()) {
                continue;
            }
            Path manifestPath = machine.manifestPath();
            Path catalogPath = machine.catalogPath();
            if (
                manifestPath == null
                    && catalogPath == null
                    && "local".equals(machine.transport())
            ) {
                if (ActionCatalogLoader.notBlank(settings.hostCatalog())) {
                    catalogPath = Path.of(settings.hostCatalog());
                } else if (
                    ActionCatalogLoader.notBlank(settings.scriptManifest())
                ) {
                    manifestPath = Path.of(settings.scriptManifest());
                }
            }
            if (manifestPath == null && catalogPath == null) {
                continue;
            }
            Map<String, ActionDefinition> definitions;
            Set<String> actions;
            Map<String, ManifestScript> entries;
            if (catalogPath != null) {
                var catalog = HostCatalogLoader.load(catalogPath);
                entries = catalog.actions();
                definitions = ManifestActionCatalog.build(
                    new ScriptManifestLoader.LoadedManifest(
                        catalog.sourcePath(),
                        entries
                    )
                );
                actions = entries.keySet();
            } else {
                var loaded = ScriptManifestLoader.load(manifestPath);
                entries = loaded.scripts();
                definitions = ManifestActionCatalog.build(loaded);
                actions = entries.keySet();
            }
            if (enricher != null) {
                definitions = enricher.enrich(
                    definitions,
                    entries,
                    machine
                );
            }
            routes.put(
                machine.machineId(),
                new MachineRouting(
                    machine,
                    definitions,
                    actions
                )
            );
        }
        this.routings = Collections.unmodifiableMap(routes);
    }

    public static MachineActionRouter fromSettings(Settings settings) {
        if (!ActionCatalogLoader.notBlank(settings.machineRegistry())) {
            return null;
        }
        return new MachineActionRouter(settings);
    }

    public static MachineActionRouter fromSettings(
        Settings settings,
        ActionDefinitionEnricher enricher
    ) {
        if (!ActionCatalogLoader.notBlank(settings.machineRegistry())) {
            return null;
        }
        return new MachineActionRouter(settings, enricher);
    }

    public MachineDefinition resolve(String target) {
        return config.resolve(target);
    }

    public MachineRouting routingFor(MachineDefinition machine) {
        return routings.get(machine.machineId());
    }

    public Set<String> identifiers() {
        return config.identifiers();
    }

    public List<Map<String, Object>> describe() {
        var items = new ArrayList<Map<String, Object>>();
        for (var machine : config.machines()) {
            var routing = routings.get(machine.machineId());
            var item = new LinkedHashMap<String, Object>();
            item.put("machine_id", machine.machineId());
            item.put("name", machine.name());
            item.put("address", machine.address());
            item.put("transport", machine.transport());
            item.put("environment", machine.environment());
            item.put("tags", machine.tags());
            item.put("aliases", machine.aliases());
            item.put("enabled", machine.enabled());
            item.put(
                "manifest",
                machine.manifestPath() == null
                    ? null
                    : machine.manifestPath().toString()
            );
            item.put(
                "catalog",
                machine.catalogPath() == null
                    ? null
                    : machine.catalogPath().toString()
            );
            item.put(
                "actions",
                routing == null
                    ? List.of()
                    : List.copyOf(new TreeSet<>(routing.actions()))
            );
            items.add(item);
        }
        return List.copyOf(items);
    }

    public List<Map<String, Object>> describeMachineActions() {
        var items = new ArrayList<Map<String, Object>>();
        for (var machine : config.machines()) {
            var routing = routings.get(machine.machineId());
            if (routing == null) {
                continue;
            }
            for (var name : new TreeSet<>(routing.actions())) {
                var definition = routing.definitions().get(name);
                if (definition == null) {
                    continue;
                }
                var metadata = new LinkedHashMap<String, Object>(
                    definition.metadata()
                );
                metadata.put("machine_id", machine.machineId());
                items.add(metadata);
            }
        }
        return List.copyOf(items);
    }
}
