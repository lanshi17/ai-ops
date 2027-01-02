package dev.lanshi.aiops.infrastructure.execution.registry;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * In-memory action registry keyed by canonical action name.
 */
public final class ActionRegistry {

    private final Map<String, ActionDefinition> actions = new LinkedHashMap<>();

    public void register(ActionDefinition definition) {
        if (actions.containsKey(definition.name())) {
            throw new IllegalArgumentException(
                "Action already registered: " + definition.name()
            );
        }
        actions.put(definition.name(), definition);
    }

    public Optional<ActionDefinition> get(String name) {
        return Optional.ofNullable(actions.get(name));
    }

    public List<ActionDefinition> all() {
        return actions.values().stream()
            .sorted(java.util.Comparator.comparing(ActionDefinition::name))
            .toList();
    }

    public List<String> names() {
        return all().stream().map(ActionDefinition::name).toList();
    }

    public List<Map<String, Object>> describe() {
        return all().stream().map(ActionDefinition::metadata).toList();
    }
}
