package dev.lanshi.aiops.infrastructure.execution.manifest;

import java.nio.file.Path;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Immutable view of one script entry declared by a machine-local manifest.
 */
public record ManifestScript(
    String action,
    Path scriptPath,
    String reference,
    String sha256,
    String source,
    String category,
    String description,
    Double timeoutSeconds,
    String riskLevel,
    Boolean requiresHuman,
    Boolean autoExecute,
    Boolean readOnly,
    Boolean deduplicate,
    List<String> freeTextFields,
    Map<String, Object> schema,
    List<ManifestArgvItem> argv,
    String rollbackAction,
    String preCheckAction,
    String postCheckAction
) {

    public ManifestScript {
        Objects.requireNonNull(action, "action");
        Objects.requireNonNull(scriptPath, "scriptPath");
        Objects.requireNonNull(reference, "reference");
        freeTextFields = freeTextFields == null
            ? null
            : List.copyOf(freeTextFields);
        schema = schema == null
            ? null
            : Collections.unmodifiableMap(new LinkedHashMap<>(schema));
        argv = argv == null ? null : List.copyOf(argv);
    }
}
