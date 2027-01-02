package dev.lanshi.aiops.infrastructure.execution.action_wrapper;

import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.execution.registry.ActionDefinition;
import dev.lanshi.aiops.infrastructure.execution.registry.ActionRegistry;
import dev.lanshi.aiops.infrastructure.execution.runners.RunnerError;
import dev.lanshi.aiops.infrastructure.execution.runners.RunnerSupport;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import dev.lanshi.aiops.infrastructure.security.ApprovalParamsHash;
import dev.lanshi.aiops.infrastructure.security.Redactor;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.function.BooleanSupplier;
import tools.jackson.databind.json.JsonMapper;

/**
 * CONTRACT-ACTION-WRAPPER v1 execution engine with validation, local/remote
 * script and runner handlers, health checks and durable idempotency.
 */
public final class ActionWrapper implements AutoCloseable {

    public record Result(Map<String, Object> output, int exitCode) {}

    private final JsonCodec codec;
    private final Map<String, ActionDefinition> definitions;
    private final MachineActionRouter machineRouter;
    private final ActionRequestValidator validator;
    private final ActionIdempotencyStore idempotencyStore;
    private final boolean ownsStore;

    public ActionWrapper(Settings settings) {
        this(null, settings, null, null, null, null);
    }

    public ActionWrapper(
        Settings settings,
        ActionIdempotencyStore idempotencyStore
    ) {
        this(null, settings, idempotencyStore, null, null, null);
    }

    public ActionWrapper(
        Settings settings,
        ActionIdempotencyStore idempotencyStore,
        ActionExecutionOptions executionOptions
    ) {
        this(
            null,
            settings,
            idempotencyStore,
            null,
            executionOptions,
            null
        );
    }

    public ActionWrapper(
        ActionRegistry registry,
        Settings settings,
        ActionIdempotencyStore idempotencyStore
    ) {
        this(registry, settings, idempotencyStore, null, null, null);
    }

    public ActionWrapper(
        ActionRegistry registry,
        Settings settings,
        ActionIdempotencyStore idempotencyStore,
        MachineActionRouter machineRouter
    ) {
        this(
            registry,
            settings,
            idempotencyStore,
            machineRouter,
            null,
            null
        );
    }

    public ActionWrapper(
        ActionRegistry registry,
        Settings settings,
        ActionIdempotencyStore idempotencyStore,
        MachineActionRouter machineRouter,
        ActionExecutionOptions executionOptions,
        JsonCodec codec
    ) {
        this.codec = codec == null ? defaultCodec() : codec;
        Map<String, ActionDefinition> loadedDefinitions;
        MachineActionRouter effectiveRouter;
        if (registry != null) {
            var map = new LinkedHashMap<String, ActionDefinition>();
            for (var definition : registry.all()) {
                map.put(definition.name(), definition);
            }
            loadedDefinitions = Collections.unmodifiableMap(map);
            effectiveRouter = machineRouter;
        } else {
            var options = executionOptions == null
                ? ActionExecutionOptions.defaults(settings)
                : executionOptions;
            var catalog = new ExecutableActionCatalog(settings, options);
            loadedDefinitions = catalog.loadGlobal();
            effectiveRouter = machineRouter != null
                ? machineRouter
                : MachineActionRouter.fromSettings(settings, catalog);
        }
        this.definitions = loadedDefinitions;
        this.machineRouter = effectiveRouter;
        this.validator = new ActionRequestValidator(
            loadedDefinitions,
            effectiveRouter,
            ActionRequestValidator.allowedTargets(
                settings,
                effectiveRouter
            )
        );
        if (idempotencyStore != null) {
            this.idempotencyStore = idempotencyStore;
            this.ownsStore = false;
        } else if (
            settings.actionStateDbPath() != null
                && !settings.actionStateDbPath().isBlank()
        ) {
            var created = new ActionIdempotencyStore(
                settings.actionStateDbPath(),
                this.codec
            );
            created.pruneFinished(settings.actionStateRetentionDays());
            this.idempotencyStore = created;
            this.ownsStore = true;
        } else {
            this.idempotencyStore = null;
            this.ownsStore = false;
        }
    }

    public Result execute(Object payload) {
        return execute(payload, () -> false);
    }

    public Result execute(
        Object payload,
        BooleanSupplier cancelled
    ) {
        long started = System.nanoTime();
        var preliminary = ActionRequestValidator.preliminary(payload);
        String activeIdemKey = null;
        boolean activeDedup = false;
        try {
            var validated = validator.validate(payload);
            var request = validated.request();
            var selection = validated.selection();
            var definition = selection.definition();
            var machine = selection.machine();
            if (
                !definition.readOnly()
                    && ("high".equals(definition.riskLevel())
                        || "critical".equals(definition.riskLevel()))
                    && (definition.rollbackAction() == null
                        || definition.rollbackAction().isBlank())
                    && !definition.legacyRollbackExempt()
            ) {
                throw ActionRequestValidator.failure(
                    "ROLLBACK_NOT_DEFINED",
                    "High-risk write action requires a paired rollback_action before execution",
                    ActionExitCodes.VALIDATION,
                    null
                );
            }
            if (cancelled != null && cancelled.getAsBoolean()) {
                throw ActionRequestValidator.failure(
                    "CANCELLED",
                    "Action was cancelled before execution",
                    ActionExitCodes.CANCELLED,
                    null
                );
            }
            var idempotencyTarget = machine != null
                ? machine.machineId()
                : request.target();
            var requestHash = requestHash(
                request.incidentId(),
                request.action(),
                idempotencyTarget,
                request.params()
            );
            var idemKey = "action:" + requestHash;
            if (definition.deduplicate() && idempotencyStore != null) {
                var decision = idempotencyStore.begin(idemKey, requestHash);
                if (
                    decision.outcome()
                        == ActionIdempotencyStore.Outcome.COMPLETED
                        && decision.response() != null
                ) {
                    var stored = new LinkedHashMap<String, Object>(
                        decision.response()
                    );
                    var result = stored.get("result") instanceof Map<?, ?> raw
                        ? stringKeyedMap(raw)
                        : new LinkedHashMap<String, Object>();
                    result.put("duplicate", true);
                    stored.put("result", result);
                    int exitCode = decision.exitCode() == null
                        ? ActionExitCodes.OK
                        : decision.exitCode();
                    return new Result(stored, exitCode);
                }
                if (
                    decision.outcome()
                        == ActionIdempotencyStore.Outcome.IN_PROGRESS
                ) {
                    var failure = ActionRequestValidator.failure(
                        "ACTION_IN_PROGRESS",
                        "An identical action is already in progress",
                        ActionExitCodes.IDEMPOTENCY,
                        null
                    );
                    return new Result(
                        ActionPreflight.failureOutput(
                            failure,
                            request.incidentId(),
                            request.action(),
                            request.target(),
                            started,
                            Map.of()
                        ),
                        failure.exitCode()
                    );
                }
                activeIdemKey = idemKey;
                activeDedup = true;
            }
            var context = new ActionContext(
                request.incidentId(),
                request.action(),
                machine == null ? request.target() : machine.address(),
                stringKeyedMap((Map<?, ?>) request.params()),
                definition.timeoutSeconds(),
                definition
            );
            var handler = definition.handler();
            if (handler == null) {
                throw ActionRequestValidator.failure(
                    "EXECUTION_FAILED",
                    "Action handler is not configured",
                    ActionExitCodes.EXECUTION_FAILED,
                    null
                );
            }
            Map<String, Object> rawResult;
            try {
                rawResult = RunnerSupport.runWithTimeout(
                    () -> invokeHandler(handler, context),
                    definition.timeoutSeconds(),
                    request.action()
                );
            } catch (RunnerError error) {
                if ("RUNNER_TIMEOUT".equals(error.code())) {
                    throw ActionRequestValidator.failure(
                        "TIMEOUT",
                        "Action timed out",
                        ActionExitCodes.TIMEOUT,
                        null
                    );
                }
                var mapped = ExecutableActionCatalog.runnerError(error);
                throw ActionRequestValidator.failure(
                    mapped.code(),
                    mapped.message(),
                    mapped.exitCode(),
                    mapped.details()
                );
            }
            if (rawResult == null) {
                rawResult = Map.of();
            }
            var sanitizedResult = redactedStringKeyedMap(rawResult);
            if (definition.healthCheckAction() != null) {
                Object healthRaw;
                try {
                    healthRaw = RunnerSupport.runWithTimeout(
                        () -> definition.healthCheckAction()
                            .check(context),
                        definition.timeoutSeconds(),
                        request.action() + "-health"
                    );
                } catch (RuntimeException exception) {
                    var unhealthy = new LinkedHashMap<String, Object>();
                    unhealthy.put("healthy", false);
                    unhealthy.put(
                        "error",
                        exception.getClass().getSimpleName()
                    );
                    healthRaw = unhealthy;
                }
                Map<String, Object> health;
                if (healthRaw instanceof Map<?, ?> map) {
                    health = redactedStringKeyedMap(map);
                } else {
                    health = new LinkedHashMap<>();
                    health.put(
                        "healthy",
                        healthRaw instanceof Boolean bool
                            ? bool
                            : truthy(healthRaw)
                    );
                }
                sanitizedResult.put("health_check", health);
                if (!Boolean.TRUE.equals(health.get("healthy"))) {
                    var details = new LinkedHashMap<String, Object>();
                    details.put("health_check", health);
                    var failure = ActionRequestValidator.failure(
                        "HEALTH_CHECK_FAILED",
                        "Action completed but health check did not pass",
                        ActionExitCodes.EXECUTION_FAILED,
                        details
                    );
                    var output = ActionPreflight.failureOutput(
                        failure,
                        request.incidentId(),
                        request.action(),
                        request.target(),
                        started,
                        sanitizedResult
                    );
                    finishIdempotency(
                        definition,
                        idemKey,
                        output,
                        failure.exitCode()
                    );
                    return new Result(output, failure.exitCode());
                }
            }
            var output = ActionPreflight.output(
                true,
                request.incidentId(),
                request.action(),
                request.target(),
                sanitizedResult,
                null,
                ActionPreflight.elapsedMs(started)
            );
            if (definition.deduplicate() && idempotencyStore != null) {
                idempotencyStore.finish(
                    idemKey,
                    "completed",
                    output,
                    ActionExitCodes.OK
                );
                activeIdemKey = null;
            }
            return new Result(output, ActionExitCodes.OK);
        } catch (ActionFailure failure) {
            var output = ActionPreflight.failureOutput(
                failure,
                preliminary.incidentId(),
                preliminary.action(),
                preliminary.target(),
                started,
                Map.of()
            );
            if (
                activeDedup
                    && activeIdemKey != null
                    && idempotencyStore != null
            ) {
                try {
                    idempotencyStore.finish(
                        activeIdemKey,
                        "completed",
                        output,
                        failure.exitCode()
                    );
                } catch (RuntimeException ignored) {
                    // Preserve the original wrapper failure.
                }
            }
            return new Result(output, failure.exitCode());
        } catch (RuntimeException exception) {
            var failure = ActionRequestValidator.failure(
                "INTERNAL_ERROR",
                "Unexpected wrapper error: "
                    + exception.getClass().getSimpleName(),
                ActionExitCodes.EXECUTION_FAILED,
                null
            );
            var output = ActionPreflight.failureOutput(
                failure,
                preliminary.incidentId(),
                preliminary.action(),
                preliminary.target(),
                started,
                Map.of()
            );
            if (
                activeDedup
                    && activeIdemKey != null
                    && idempotencyStore != null
            ) {
                try {
                    idempotencyStore.finish(
                        activeIdemKey,
                        "completed",
                        output,
                        failure.exitCode()
                    );
                } catch (RuntimeException ignored) {
                    // Preserve the original wrapper failure.
                }
            }
            return new Result(output, failure.exitCode());
        }
    }

    public Result executeStdin(String raw) {
        long started = System.nanoTime();
        Object payload;
        if (raw == null || raw.isBlank()) {
            payload = null;
        } else {
            try {
                payload = codec.parse(raw);
            } catch (RuntimeException exception) {
                var failure = ActionRequestValidator.failure(
                    "VALIDATION_ERROR",
                    "Input is not valid JSON",
                    ActionExitCodes.VALIDATION,
                    null
                );
                return new Result(
                    ActionPreflight.failureOutput(
                        failure,
                        "",
                        "",
                        "",
                        started,
                        Map.of()
                    ),
                    failure.exitCode()
                );
            }
        }
        return execute(payload);
    }

    public Result validatePayload(Object payload) {
        long started = System.nanoTime();
        var preliminary = ActionRequestValidator.preliminary(payload);
        try {
            var validated = validator.validate(payload);
            var definition = validated.selection().definition();
            var machine = validated.selection().machine();
            var validationResult = new LinkedHashMap<String, Object>();
            validationResult.put("valid", true);
            validationResult.put("would_execute", false);
            validationResult.put("action", definition.name());
            validationResult.put(
                "machine_id",
                machine == null ? null : machine.machineId()
            );
            validationResult.put(
                "risk_level",
                definition.riskLevel()
            );
            validationResult.put(
                "requires_human",
                definition.requiresHuman()
            );
            validationResult.put(
                "auto_execute",
                definition.autoExecute()
            );
            validationResult.put("read_only", definition.readOnly());
            validationResult.put(
                "deduplicate",
                definition.deduplicate()
            );
            validationResult.put(
                "timeout_seconds",
                definition.timeoutSeconds()
            );
            validationResult.put("category", definition.category());
            validationResult.put(
                "source_script",
                definition.sourceScript()
            );
            var output = ActionPreflight.output(
                true,
                validated.request().incidentId(),
                validated.request().action(),
                validated.request().target(),
                Redactor.redactData(validationResult),
                null,
                ActionPreflight.elapsedMs(started)
            );
            return new Result(output, ActionExitCodes.OK);
        } catch (ActionFailure failure) {
            return new Result(
                ActionPreflight.failureOutput(
                    failure,
                    preliminary.incidentId(),
                    preliminary.action(),
                    preliminary.target(),
                    started,
                    Map.of()
                ),
                failure.exitCode()
            );
        } catch (RuntimeException exception) {
            var failure = ActionRequestValidator.failure(
                "INTERNAL_ERROR",
                "Unexpected wrapper error: "
                    + exception.getClass().getSimpleName(),
                ActionExitCodes.EXECUTION_FAILED,
                null
            );
            return new Result(
                ActionPreflight.failureOutput(
                    failure,
                    preliminary.incidentId(),
                    preliminary.action(),
                    preliminary.target(),
                    started,
                    Map.of()
                ),
                failure.exitCode()
            );
        }
    }

    public Result validateStdin(String raw) {
        long started = System.nanoTime();
        Object payload;
        if (raw == null || raw.isBlank()) {
            payload = null;
        } else {
            try {
                payload = codec.parse(raw);
            } catch (RuntimeException exception) {
                var failure = ActionRequestValidator.failure(
                    "VALIDATION_ERROR",
                    "Input is not valid JSON",
                    ActionExitCodes.VALIDATION,
                    null
                );
                return new Result(
                    ActionPreflight.failureOutput(
                        failure,
                        "",
                        "",
                        "",
                        started,
                        Map.of()
                    ),
                    failure.exitCode()
                );
            }
        }
        return validatePayload(payload);
    }

    public Map<String, Object> catalog() {
        var actions = new ArrayList<Map<String, Object>>();
        for (var name : new TreeSet<>(definitions.keySet())) {
            actions.add(definitions.get(name).metadata());
        }
        var result = new LinkedHashMap<String, Object>();
        result.put("actions", List.copyOf(actions));
        result.put(
            "machines",
            machineRouter == null
                ? List.of()
                : machineRouter.describe()
        );
        result.put(
            "machine_actions",
            machineRouter == null
                ? List.of()
                : machineRouter.describeMachineActions()
        );
        return result;
    }

    @Override
    public void close() {
        if (ownsStore && idempotencyStore != null) {
            idempotencyStore.close();
        }
    }

    private Map<String, Object> invokeHandler(
        dev.lanshi.aiops.infrastructure.execution.registry.ActionHandler handler,
        ActionContext context
    ) {
        try {
            return handler.handle(context);
        } catch (ActionError error) {
            throw ActionRequestValidator.failure(
                error.code(),
                error.message(),
                error.exitCode(),
                error.details()
            );
        } catch (RunnerError error) {
            var mapped = ExecutableActionCatalog.runnerError(error);
            throw ActionRequestValidator.failure(
                mapped.code(),
                mapped.message(),
                mapped.exitCode(),
                mapped.details()
            );
        }
    }

    private void finishIdempotency(
        ActionDefinition definition,
        String idemKey,
        Map<String, Object> output,
        int exitCode
    ) {
        if (definition.deduplicate() && idempotencyStore != null) {
            idempotencyStore.finish(
                idemKey,
                "completed",
                output,
                exitCode
            );
        }
    }

    static String requestHash(
        String incidentId,
        String action,
        String target,
        Object params
    ) {
        var material = new LinkedHashMap<String, Object>();
        material.put("incident_id", incidentId);
        material.put("action", action);
        material.put("target", target);
        material.put("params", params);
        var canonical = ApprovalParamsHash.canonicalJson(material);
        try {
            var digest = MessageDigest.getInstance("SHA-256")
                .digest(canonical.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException(
                "SHA-256 is not available",
                exception
            );
        }
    }

    private static Map<String, Object> stringKeyedMap(Map<?, ?> raw) {
        var result = new LinkedHashMap<String, Object>();
        raw.forEach((key, value) ->
            result.put(String.valueOf(key), value)
        );
        return result;
    }

    private static Map<String, Object> redactedStringKeyedMap(
        Object value
    ) {
        var redacted = Redactor.redactData(value);
        if (redacted instanceof Map<?, ?> map) {
            return stringKeyedMap(map);
        }
        return new LinkedHashMap<>();
    }

    private static Map<String, Object> redactedStringKeyedMap(
        Map<?, ?> value
    ) {
        return redactedStringKeyedMap((Object) value);
    }

    private static boolean truthy(Object value) {
        if (value == null) {
            return false;
        }
        if (value instanceof Boolean bool) {
            return bool;
        }
        if (value instanceof String text) {
            return !text.isEmpty();
        }
        if (value instanceof Number number) {
            return number.doubleValue() != 0.0;
        }
        if (value instanceof java.util.Collection<?> collection) {
            return !collection.isEmpty();
        }
        if (value instanceof Map<?, ?> map) {
            return !map.isEmpty();
        }
        return true;
    }

    private static JsonCodec defaultCodec() {
        return new JsonCodec(JsonMapper.builder().build());
    }
}
