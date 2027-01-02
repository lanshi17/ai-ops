package dev.lanshi.aiops.infrastructure.execution.action_wrapper;

import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.execution.registry.ActionDefinition;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import dev.lanshi.aiops.infrastructure.security.Redactor;
import java.util.LinkedHashMap;
import java.util.Map;
import tools.jackson.databind.json.JsonMapper;

/**
 * Validates Action Wrapper payloads without executing handlers or mutating
 * idempotency state.
 */
public final class ActionPreflight {

    public record Result(Map<String, Object> output, int exitCode) {}

    private final ActionRequestValidator validator;
    private final JsonCodec codec;

    public ActionPreflight(Settings settings) {
        this(settings, defaultCodec());
    }

    public ActionPreflight(Settings settings, JsonCodec codec) {
        this.codec = codec;
        var definitions = ActionCatalogLoader.load(settings);
        var router = MachineActionRouter.fromSettings(settings);
        this.validator = new ActionRequestValidator(
            definitions,
            router,
            ActionRequestValidator.allowedTargets(settings, router)
        );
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
            validationResult.put("source_script", definition.sourceScript());
            var output = output(
                true,
                validated.request().incidentId(),
                validated.request().action(),
                validated.request().target(),
                Redactor.redactData(validationResult),
                null,
                elapsedMs(started)
            );
            return new Result(output, ActionExitCodes.OK);
        } catch (ActionFailure failure) {
            return new Result(
                failureOutput(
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
                failureOutput(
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
                    failureOutput(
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

    static Map<String, Object> output(
        boolean success,
        String incidentId,
        String action,
        String target,
        Object result,
        Object error,
        double durationMs
    ) {
        var output = new LinkedHashMap<String, Object>();
        output.put("success", success);
        output.put("incident_id", incidentId);
        output.put("action", action);
        output.put("target", target);
        output.put("result", result == null ? Map.of() : result);
        output.put("error", error);
        output.put("duration_ms", durationMs);
        return output;
    }

    static Map<String, Object> failureOutput(
        ActionFailure failure,
        String incidentId,
        String action,
        String target,
        long started,
        Object result
    ) {
        var error = new LinkedHashMap<String, Object>();
        error.put("code", failure.code());
        error.put("message", failure.getMessage());
        if (failure.details() != null) {
            error.put(
                "details",
                Redactor.redactData(failure.details())
            );
        }
        return output(
            false,
            incidentId,
            action,
            target,
            Redactor.redactData(result),
            error,
            elapsedMs(started)
        );
    }

    static double elapsedMs(long started) {
        return Math.max(
            0.0,
            (System.nanoTime() - started) / 1_000_000.0
        );
    }

    private static JsonCodec defaultCodec() {
        return new JsonCodec(JsonMapper.builder().build());
    }
}
