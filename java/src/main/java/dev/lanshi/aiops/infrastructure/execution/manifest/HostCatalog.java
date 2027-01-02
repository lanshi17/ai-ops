package dev.lanshi.aiops.infrastructure.execution.manifest;

import java.nio.file.Path;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Unified host catalog with inventory roots, registered Actions and ignored
 * path patterns.
 */
public record HostCatalog(
    Path sourcePath,
    List<Path> roots,
    Map<String, ManifestScript> actions,
    List<IgnoredRule> ignored
) {

    public record IgnoredRule(
        String pattern,
        String category,
        String reason
    ) {}

    public HostCatalog {
        Objects.requireNonNull(sourcePath, "sourcePath");
        roots = List.copyOf(roots);
        actions = Collections.unmodifiableMap(new LinkedHashMap<>(actions));
        ignored = List.copyOf(ignored);
    }
}
