package dev.lanshi.aiops.infrastructure.script;

import java.nio.file.Path;
import java.util.List;

/**
 * Inputs for a read-only script inventory scan.
 */
public record ScriptInventoryOptions(
    List<Path> roots,
    Path manifestPath,
    Path policyPath,
    Path catalogPath,
    String machineId,
    int maxDepth
) {

    public ScriptInventoryOptions {
        roots = roots == null ? List.of() : List.copyOf(roots);
    }
}
