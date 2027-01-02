package dev.lanshi.aiops.infrastructure.script;

import java.nio.file.Path;
import java.util.List;

/**
 * Loaded inventory screening policy.
 */
public record InventoryPolicy(
    Path sourcePath,
    List<InventoryPolicyRule> rules
) {

    public InventoryPolicy {
        rules = List.copyOf(rules);
    }
}
