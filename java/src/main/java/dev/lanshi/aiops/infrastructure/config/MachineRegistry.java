package dev.lanshi.aiops.infrastructure.config;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Validated set of machine definitions with unambiguous target identifiers.
 */
public final class MachineRegistry {

    private final List<MachineDefinition> machines;
    private final Map<String, MachineDefinition> byIdentifier;

    public MachineRegistry(List<MachineDefinition> machines) {
        this.machines = List.copyOf(machines);
        var mapping = new LinkedHashMap<String, MachineDefinition>();
        for (var machine : this.machines) {
            for (var identifier : machine.identifiers()) {
                var existing = mapping.get(identifier);
                if (
                    existing != null
                        && !existing.machineId().equals(machine.machineId())
                ) {
                    throw new MachineConfigException(
                        "target identifier '" + identifier
                            + "' is used by both " + existing.machineId()
                            + " and " + machine.machineId()
                    );
                }
                mapping.put(identifier, machine);
            }
        }
        this.byIdentifier = Collections.unmodifiableMap(mapping);
    }

    public List<MachineDefinition> machines() {
        return machines;
    }

    public MachineDefinition resolve(String target) {
        return byIdentifier.get(target);
    }

    public MachineDefinition findByMachineId(String machineId) {
        for (var machine : machines) {
            if (machine.machineId().equals(machineId)) {
                return machine;
            }
        }
        return null;
    }

    public Set<String> identifiers() {
        return byIdentifier.keySet();
    }
}
