package dev.lanshi.aiops.infrastructure.execution.action_wrapper;

import dev.lanshi.aiops.infrastructure.execution.registry.ActionDefinition;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Validated execution context passed to an Action handler.
 */
public record ActionContext(
    String incidentId,
    String action,
    String target,
    Map<String, Object> params,
    double timeoutSeconds,
    ActionDefinition definition
) {

    public ActionContext {
        Objects.requireNonNull(incidentId, "incidentId");
        Objects.requireNonNull(action, "action");
        Objects.requireNonNull(target, "target");
        params = Collections.unmodifiableMap(new LinkedHashMap<>(params));
    }
}
