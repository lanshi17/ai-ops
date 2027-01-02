package dev.lanshi.aiops.infrastructure.execution.action_wrapper;

import dev.lanshi.aiops.infrastructure.config.MachineDefinition;
import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.execution.registry.ActionDefinition;
import dev.lanshi.aiops.infrastructure.execution.registry.ActionSchemaValidator;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;

/**
 * Shared Action Wrapper request validation used by preflight and execution.
 */
final class ActionRequestValidator {

    record Request(
        String incidentId,
        String action,
        String target,
        Object params
    ) {}

    record Selection(
        ActionDefinition definition,
        MachineDefinition machine
    ) {}

    record Validated(Request request, Selection selection) {}

    record Preliminary(
        String incidentId,
        String action,
        String target
    ) {}

    private static final Pattern INCIDENT_ID = Pattern.compile(
        "^[^\\s\\x00-\\x1f\\x7f]{1,128}$",
        Pattern.UNICODE_CHARACTER_CLASS
    );
    private static final Pattern ACTION_NAME = Pattern.compile(
        "^[a-z][a-z0-9_.-]{0,63}$"
    );
    private static final Pattern TARGET = Pattern.compile(
        "^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,255}$"
    );
    private static final Pattern SHELL_METACHAR = Pattern.compile(
        "[;&|`$<>\"'\\\\\\n\\r\\t(){}\\[\\]*?!~]"
    );
    private static final Set<String> TOP_LEVEL_FIELDS = Set.of(
        "incident_id",
        "action",
        "target",
        "params"
    );

    private final Map<String, ActionDefinition> definitions;
    private final MachineActionRouter machineRouter;
    private final Set<String> allowedTargets;

    ActionRequestValidator(
        Map<String, ActionDefinition> definitions,
        MachineActionRouter machineRouter,
        Set<String> allowedTargets
    ) {
        this.definitions = definitions;
        this.machineRouter = machineRouter;
        this.allowedTargets = Set.copyOf(allowedTargets);
    }

    static Set<String> allowedTargets(
        Settings settings,
        MachineActionRouter machineRouter
    ) {
        var targets = new LinkedHashSet<>(settings.allowedTargets());
        if (machineRouter != null) {
            targets.addAll(machineRouter.identifiers());
        }
        return Set.copyOf(targets);
    }

    static Preliminary preliminary(Object payload) {
        String incidentId = "";
        String action = "";
        String target = "";
        if (payload instanceof Map<?, ?> map) {
            if (map.get("incident_id") instanceof String text) {
                incidentId = text;
            }
            if (map.get("action") instanceof String text) {
                action = text;
            }
            if (map.get("target") instanceof String text) {
                target = text;
            }
        }
        return new Preliminary(incidentId, action, target);
    }

    Validated validate(Object payload) {
        var request = validateTopLevel(payload);
        var selection = validateAction(
            request.action(),
            request.target()
        );
        var violations = ActionSchemaValidator.validate(
            selection.definition().schema(),
            request.params()
        );
        if (!violations.isEmpty()) {
            var ordered = new ArrayList<>(violations);
            ordered.sort(
                Comparator.comparing(
                    ActionSchemaValidator.SchemaViolation::path
                )
            );
            var first = ordered.getFirst();
            var details = new LinkedHashMap<String, Object>();
            details.put("path", first.path());
            details.put("reason", truncate(first.reason(), 300));
            throw failure(
                "VALIDATION_ERROR",
                "params failed Action schema validation",
                ActionExitCodes.VALIDATION,
                details
            );
        }
        checkUnsafeValues(
            request.params(),
            "",
            selection.definition().freeTextFields()
        );
        return new Validated(request, selection);
    }

    private Request validateTopLevel(Object payload) {
        if (!(payload instanceof Map<?, ?> rawPayload)) {
            throw failure(
                "VALIDATION_ERROR",
                "Input must be a JSON object",
                ActionExitCodes.VALIDATION,
                null
            );
        }
        var payloadMap = new LinkedHashMap<String, Object>();
        rawPayload.forEach((key, value) ->
            payloadMap.put(String.valueOf(key), value)
        );
        var missing = new TreeSet<String>();
        var extra = new TreeSet<String>();
        for (var expected : TOP_LEVEL_FIELDS) {
            if (!payloadMap.containsKey(expected)) {
                missing.add(expected);
            }
        }
        for (var key : payloadMap.keySet()) {
            if (!TOP_LEVEL_FIELDS.contains(key)) {
                extra.add(key);
            }
        }
        if (!missing.isEmpty() || !extra.isEmpty()) {
            var details = new LinkedHashMap<String, Object>();
            details.put("missing", List.copyOf(missing));
            details.put("extra", List.copyOf(extra));
            throw failure(
                "VALIDATION_ERROR",
                "Input fields must be exactly incident_id, action, target, params",
                ActionExitCodes.VALIDATION,
                details
            );
        }
        var incidentId = payloadMap.get("incident_id");
        var action = payloadMap.get("action");
        var target = payloadMap.get("target");
        var params = payloadMap.get("params");
        if (
            !(incidentId instanceof String incidentText)
                || !INCIDENT_ID.matcher(incidentText).matches()
        ) {
            throw failure(
                "VALIDATION_ERROR",
                "incident_id is invalid",
                ActionExitCodes.VALIDATION,
                null
            );
        }
        if (
            !(action instanceof String actionText)
                || !ACTION_NAME.matcher(actionText).matches()
        ) {
            throw failure(
                "VALIDATION_ERROR",
                "action is invalid",
                ActionExitCodes.VALIDATION,
                null
            );
        }
        if (
            !(target instanceof String targetText)
                || !TARGET.matcher(targetText).matches()
        ) {
            throw failure(
                "VALIDATION_ERROR",
                "target is invalid or contains unsafe characters",
                ActionExitCodes.VALIDATION,
                null
            );
        }
        if (SHELL_METACHAR.matcher(targetText).find()) {
            throw failure(
                "VALIDATION_ERROR",
                "target contains shell metacharacters",
                ActionExitCodes.VALIDATION,
                null
            );
        }
        if (!(params instanceof Map<?, ?>)) {
            throw failure(
                "VALIDATION_ERROR",
                "params must be an object",
                ActionExitCodes.VALIDATION,
                null
            );
        }
        return new Request(incidentText, actionText, targetText, params);
    }

    private Selection validateAction(String action, String target) {
        var machine = machineRouter == null
            ? null
            : machineRouter.resolve(target);
        ActionDefinition definition = null;
        if (machine != null) {
            if (!machine.enabled()) {
                var details = new LinkedHashMap<String, Object>();
                details.put("machine_id", machine.machineId());
                throw failure(
                    "FORBIDDEN_TARGET",
                    "Target machine is disabled: " + machine.machineId(),
                    ActionExitCodes.FORBIDDEN_TARGET,
                    details
                );
            }
            var routing = machineRouter.routingFor(machine);
            if (routing != null && routing.actions().contains(action)) {
                definition = routing.definitions().get(action);
            }
            if (definition == null) {
                var globalDefinition = definitions.get(action);
                if (
                    globalDefinition != null
                        && globalDefinition.sourceScript() != null
                ) {
                    var details = new LinkedHashMap<String, Object>();
                    details.put("machine_id", machine.machineId());
                    throw failure(
                        "UNKNOWN_ACTION",
                        "Action is not registered for machine "
                            + machine.machineId() + ": " + action,
                        ActionExitCodes.UNKNOWN_ACTION,
                        details
                    );
                }
                definition = globalDefinition;
            }
            if (definition == null) {
                throw failure(
                    "UNKNOWN_ACTION",
                    "Action is not registered: " + action,
                    ActionExitCodes.UNKNOWN_ACTION,
                    null
                );
            }
            if (
                definition.targets() != null
                    && !definition.targets().contains(target)
                    && !definition.targets().contains(machine.address())
            ) {
                throw failure(
                    "FORBIDDEN_TARGET",
                    "Target is not allowlisted for this action",
                    ActionExitCodes.FORBIDDEN_TARGET,
                    null
                );
            }
        } else {
            if (!allowedTargets.contains(target)) {
                throw failure(
                    "FORBIDDEN_TARGET",
                    "Target is not allowlisted for this action",
                    ActionExitCodes.FORBIDDEN_TARGET,
                    null
                );
            }
            definition = definitions.get(action);
            if (definition == null) {
                throw failure(
                    "UNKNOWN_ACTION",
                    "Action is not registered: " + action,
                    ActionExitCodes.UNKNOWN_ACTION,
                    null
                );
            }
            if (
                definition.targets() != null
                    && !definition.targets().contains(target)
            ) {
                throw failure(
                    "FORBIDDEN_TARGET",
                    "Target is not allowlisted for this action",
                    ActionExitCodes.FORBIDDEN_TARGET,
                    null
                );
            }
        }
        return new Selection(definition, machine);
    }

    private static void checkUnsafeValues(
        Object value,
        String path,
        Set<String> freeTextFields
    ) {
        if (value instanceof String text) {
            if (text.indexOf('\0') >= 0) {
                var details = new LinkedHashMap<String, Object>();
                details.put("path", path);
                throw failure(
                    "VALIDATION_ERROR",
                    "String contains NUL byte",
                    ActionExitCodes.VALIDATION,
                    details
                );
            }
            var firstSegment = path.split("\\.", 2)[0];
            if (
                freeTextFields.contains(path)
                    || freeTextFields.contains(firstSegment)
            ) {
                return;
            }
            boolean controlCharacter = text.chars().anyMatch(character ->
                character < 32 || character == 127
            );
            if (SHELL_METACHAR.matcher(text).find() || controlCharacter) {
                var details = new LinkedHashMap<String, Object>();
                details.put("path", path);
                throw failure(
                    "VALIDATION_ERROR",
                    "String contains shell metacharacters or control characters",
                    ActionExitCodes.VALIDATION,
                    details
                );
            }
        } else if (value instanceof Map<?, ?> map) {
            for (var entry : map.entrySet()) {
                var key = String.valueOf(entry.getKey());
                var childPath = path.isEmpty() ? key : path + "." + key;
                checkUnsafeValues(
                    entry.getValue(),
                    childPath,
                    freeTextFields
                );
            }
        } else if (value instanceof List<?> list) {
            for (int index = 0; index < list.size(); index++) {
                checkUnsafeValues(
                    list.get(index),
                    path + "[" + index + "]",
                    freeTextFields
                );
            }
        }
    }

    static ActionFailure failure(
        String code,
        String message,
        int exitCode,
        Object details
    ) {
        return new ActionFailure(code, message, exitCode, details);
    }

    private static String truncate(String value, int maxLength) {
        if (value == null) {
            return "";
        }
        return value.length() <= maxLength
            ? value
            : value.substring(0, maxLength);
    }
}
