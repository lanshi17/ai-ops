package dev.lanshi.aiops.infrastructure.execution.action_wrapper;

import dev.lanshi.aiops.infrastructure.config.MachineDefinition;
import dev.lanshi.aiops.infrastructure.execution.manifest.ManifestScript;
import dev.lanshi.aiops.infrastructure.execution.registry.ActionDefinition;
import java.util.Map;

/**
 * Attaches execution handlers and health checks to metadata definitions for a
 * global or per-machine manifest route.
 */
@FunctionalInterface
public interface ActionDefinitionEnricher {

    Map<String, ActionDefinition> enrich(
        Map<String, ActionDefinition> definitions,
        Map<String, ManifestScript> entries,
        MachineDefinition machine
    );
}
