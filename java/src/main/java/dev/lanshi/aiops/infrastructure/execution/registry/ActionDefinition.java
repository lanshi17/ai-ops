package dev.lanshi.aiops.infrastructure.execution.registry;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Registered action metadata and parameter schema used by local policy checks
 * and catalogs.
 */
public record ActionDefinition(
    String name,
    String description,
    Map<String, Object> schema,
    String riskLevel,
    boolean requiresHuman,
    boolean autoExecute,
    boolean readOnly,
    boolean deduplicate,
    double timeoutSeconds,
    boolean healthCheck,
    String category,
    String sourceScript,
    String rollbackAction,
    String preCheckAction,
    String postCheckAction,
    Set<String> targets,
    Set<String> freeTextFields,
    boolean legacyRollbackExempt,
    ActionHandler handler,
    ActionHealthCheck healthCheckAction
) {

    public static final String DEFAULT_IDEMPOTENCY_KEY =
        "action:sha256(incident_id,action,target,params)";

    public ActionDefinition(
        String name,
        String description,
        Map<String, Object> schema,
        String riskLevel,
        boolean requiresHuman,
        boolean autoExecute,
        boolean readOnly,
        String category
    ) {
        this(
            name,
            description,
            schema,
            riskLevel,
            requiresHuman,
            autoExecute,
            readOnly,
            true,
            30.0,
            false,
            category,
            null,
            null,
            null,
            null,
            null,
            Set.of(),
            false,
            null,
            null
        );
    }

    public ActionDefinition(
        String name,
        String description,
        Map<String, Object> schema,
        String riskLevel,
        boolean requiresHuman,
        boolean autoExecute,
        boolean readOnly,
        boolean deduplicate,
        double timeoutSeconds,
        boolean healthCheck,
        String category,
        String sourceScript,
        String rollbackAction,
        String preCheckAction,
        String postCheckAction,
        Set<String> targets,
        Set<String> freeTextFields
    ) {
        this(
            name,
            description,
            schema,
            riskLevel,
            requiresHuman,
            autoExecute,
            readOnly,
            deduplicate,
            timeoutSeconds,
            healthCheck,
            category,
            sourceScript,
            rollbackAction,
            preCheckAction,
            postCheckAction,
            targets,
            freeTextFields,
            false,
            null,
            null
        );
    }

    public ActionDefinition {
        Objects.requireNonNull(name, "name");
        Objects.requireNonNull(schema, "schema");
        Objects.requireNonNull(riskLevel, "riskLevel");
        Objects.requireNonNull(category, "category");
        schema = Collections.unmodifiableMap(new LinkedHashMap<>(schema));
        targets = targets == null
            ? null
            : Collections.unmodifiableSet(new LinkedHashSet<>(targets));
        freeTextFields = freeTextFields == null
            ? Set.of()
            : Collections.unmodifiableSet(new LinkedHashSet<>(freeTextFields));
    }

    public ActionDefinition withExecution(
        ActionHandler newHandler,
        ActionHealthCheck newHealthCheck
    ) {
        return new ActionDefinition(
            name,
            description,
            schema,
            riskLevel,
            requiresHuman,
            autoExecute,
            readOnly,
            deduplicate,
            timeoutSeconds,
            healthCheck,
            category,
            sourceScript,
            rollbackAction,
            preCheckAction,
            postCheckAction,
            targets,
            freeTextFields,
            legacyRollbackExempt,
            newHandler,
            newHealthCheck
        );
    }

    public Map<String, Object> metadata() {
        var retryPolicy = new LinkedHashMap<String, Object>();
        retryPolicy.put("max_attempts", 1);
        retryPolicy.put("backoff_seconds", 0);
        retryPolicy.put("decided_by", "stackstorm");
        var result = new LinkedHashMap<String, Object>();
        result.put("name", name);
        result.put("description", description);
        result.put("timeout_seconds", timeoutSeconds);
        result.put("retry_policy", retryPolicy);
        result.put(
            "idempotency_key",
            deduplicate ? DEFAULT_IDEMPOTENCY_KEY : null
        );
        result.put("health_check", healthCheck);
        result.put("risk_level", riskLevel);
        result.put("requires_human", requiresHuman);
        result.put("auto_execute", autoExecute);
        result.put("read_only", readOnly);
        result.put("deduplicate", deduplicate);
        result.put(
            "targets",
            targets == null
                ? null
                : targets.stream().sorted().toList()
        );
        result.put("category", category);
        result.put("source_script", sourceScript);
        result.put("rollback_action", rollbackAction);
        result.put("pre_check_action", preCheckAction);
        result.put("post_check_action", postCheckAction);
        result.put("schema", schema);
        return Collections.unmodifiableMap(result);
    }
}
