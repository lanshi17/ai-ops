package dev.lanshi.aiops.infrastructure.execution.action_wrapper;

import dev.lanshi.aiops.infrastructure.config.MachineDefinition;
import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.execution.manifest.HostCatalogLoader;
import dev.lanshi.aiops.infrastructure.execution.manifest.ManifestArgvItem;
import dev.lanshi.aiops.infrastructure.execution.manifest.ManifestScript;
import dev.lanshi.aiops.infrastructure.execution.manifest.ScriptManifestLoader;
import dev.lanshi.aiops.infrastructure.execution.registry.ActionDefinition;
import dev.lanshi.aiops.infrastructure.execution.registry.ActionHealthCheck;
import dev.lanshi.aiops.infrastructure.execution.registry.ActionHandler;
import dev.lanshi.aiops.infrastructure.execution.registry.DefaultActionRegistry;
import dev.lanshi.aiops.infrastructure.execution.registry.ManifestActionCatalog;
import dev.lanshi.aiops.infrastructure.execution.runners.RunnerError;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Builds executable Action definitions by attaching built-in runner handlers
 * and manifest script handlers to metadata catalogs.
 */
public final class ExecutableActionCatalog implements ActionDefinitionEnricher {

    private static final Set<String> BUILTIN_SCRIPT_ACTIONS = Set.of(
        "notify.send",
        "deploy.run",
        "certbot.init",
        "firewall.cloudflare_sync",
        "mihomo.upgrade"
    );
    private final Settings settings;
    private final ActionExecutionOptions options;

    public ExecutableActionCatalog(
        Settings settings,
        ActionExecutionOptions options
    ) {
        this.settings = settings;
        this.options = options == null
            ? ActionExecutionOptions.defaults(settings)
            : options;
    }

    public Map<String, ActionDefinition> loadGlobal() {
        Map<String, ManifestScript> entries = Map.of();
        Map<String, ActionDefinition> definitions;
        if (notBlank(settings.hostCatalog())) {
            var catalog = HostCatalogLoader.load(
                Path.of(settings.hostCatalog())
            );
            entries = catalog.actions();
            definitions = ManifestActionCatalog.build(
                new ScriptManifestLoader.LoadedManifest(
                    catalog.sourcePath(),
                    entries
                )
            );
        } else if (notBlank(settings.scriptManifest())) {
            var loaded = ScriptManifestLoader.load(
                Path.of(settings.scriptManifest())
            );
            entries = loaded.scripts();
            definitions = ManifestActionCatalog.build(loaded);
        } else {
            var map = new LinkedHashMap<String, ActionDefinition>();
            for (var definition : DefaultActionRegistry.build().all()) {
                map.put(definition.name(), definition);
            }
            definitions = map;
        }
        return enrich(definitions, entries, null);
    }

    @Override
    public Map<String, ActionDefinition> enrich(
        Map<String, ActionDefinition> definitions,
        Map<String, ManifestScript> entries,
        MachineDefinition machine
    ) {
        var safeEntries = entries == null
            ? Map.<String, ManifestScript>of()
            : entries;
        ScriptExecutor scriptExecutor = machine != null
            && "ssh".equals(machine.transport())
            ? new RemoteScriptExecutor(
                machine,
                settings,
                options.sshFactory(),
                options.environment()
            )
            : options.localScriptExecutor();
        var result = new LinkedHashMap<String, ActionDefinition>();
        for (var definition : definitions.values()) {
            if (definition.handler() != null) {
                result.put(definition.name(), definition);
                continue;
            }
            var executable = executionFor(
                definition,
                safeEntries,
                scriptExecutor,
                machine
            );
            if (executable != null) {
                result.put(definition.name(), executable);
            } else {
                result.put(definition.name(), definition);
            }
        }
        return Collections.unmodifiableMap(result);
    }

    private ActionDefinition executionFor(
        ActionDefinition definition,
        Map<String, ManifestScript> entries,
        ScriptExecutor scriptExecutor,
        MachineDefinition machine
    ) {
        return switch (definition.name()) {
            case "service.restart" -> serviceRestart(definition);
            case "service.status" -> serviceStatus(definition);
            case "docker.restart" -> dockerRestart(definition);
            case "docker.status" -> dockerStatus(definition);
            case "docker.logs" -> dockerLogs(definition);
            case "k8s.deployment.restart" ->
                k8sDeploymentRestart(definition);
            case "k8s.deployment.status" ->
                k8sDeploymentStatus(definition);
            case "k8s.pod.logs" -> k8sPodLogs(definition);
            default -> {
                if (definition.sourceScript() != null) {
                    yield scriptAction(
                        definition,
                        entries.get(definition.name()),
                        scriptExecutor
                    );
                }
                yield null;
            }
        };
    }

    private ActionDefinition serviceRestart(ActionDefinition definition) {
        ActionHandler handler = runnerHandler(context ->
            options.linuxRunner().restartService(
                context.target(),
                requiredString(context, "service"),
                context.timeoutSeconds()
            )
        );
        ActionHealthCheck health = context -> {
            try {
                return options.linuxRunner().serviceStatus(
                    context.target(),
                    requiredString(context, "service"),
                    15.0
                );
            } catch (RunnerError error) {
                return Map.of("healthy", false);
            }
        };
        return definition.withExecution(handler, health);
    }

    private ActionDefinition serviceStatus(ActionDefinition definition) {
        return definition.withExecution(
            runnerHandler(context ->
                options.linuxRunner().serviceStatus(
                    context.target(),
                    requiredString(context, "service"),
                    context.timeoutSeconds()
                )
            ),
            null
        );
    }

    private ActionDefinition dockerRestart(ActionDefinition definition) {
        return definition.withExecution(
            runnerHandler(context ->
                options.dockerRunner().restartContainer(
                    requiredString(context, "container"),
                    context.timeoutSeconds()
                )
            ),
            null
        );
    }

    private ActionDefinition dockerStatus(ActionDefinition definition) {
        return definition.withExecution(
            runnerHandler(context ->
                options.dockerRunner().containerStatus(
                    requiredString(context, "container"),
                    context.timeoutSeconds()
                )
            ),
            null
        );
    }

    private ActionDefinition dockerLogs(ActionDefinition definition) {
        return definition.withExecution(
            runnerHandler(context ->
                options.dockerRunner().containerLogs(
                    requiredString(context, "container"),
                    tailValue(context, 100),
                    context.timeoutSeconds()
                )
            ),
            null
        );
    }

    private ActionDefinition k8sDeploymentRestart(
        ActionDefinition definition
    ) {
        return definition.withExecution(
            runnerHandler(context ->
                options.kubernetesRunner().restartDeployment(
                    requiredString(context, "namespace"),
                    requiredString(context, "deployment"),
                    context.timeoutSeconds()
                )
            ),
            null
        );
    }

    private ActionDefinition k8sDeploymentStatus(
        ActionDefinition definition
    ) {
        return definition.withExecution(
            runnerHandler(context ->
                options.kubernetesRunner().deploymentStatus(
                    requiredString(context, "namespace"),
                    requiredString(context, "deployment"),
                    context.timeoutSeconds()
                )
            ),
            null
        );
    }

    private ActionDefinition k8sPodLogs(ActionDefinition definition) {
        return definition.withExecution(
            runnerHandler(context ->
                options.kubernetesRunner().podLogs(
                    requiredString(context, "namespace"),
                    requiredString(context, "pod"),
                    tailValue(context, 100),
                    context.timeoutSeconds()
                )
            ),
            null
        );
    }

    private ActionDefinition scriptAction(
        ActionDefinition definition,
        ManifestScript entry,
        ScriptExecutor executor
    ) {
        Path scriptPath;
        String expectedSha256 = null;
        if (entry != null) {
            scriptPath = entry.scriptPath();
            expectedSha256 = entry.sha256();
        } else if (BUILTIN_SCRIPT_ACTIONS.contains(definition.name())) {
            var fileName = Path.of(definition.sourceScript())
                .getFileName()
                .toString();
            scriptPath = Path.of(settings.repositoryRoot())
                .toAbsolutePath()
                .normalize()
                .resolve("scripts")
                .resolve(fileName);
        } else {
            return null;
        }
        final Path resolvedPath = scriptPath;
        final String expectedDigest = expectedSha256;
        final boolean builtIn = BUILTIN_SCRIPT_ACTIONS.contains(
            definition.name()
        );
        ActionHandler handler = context -> {
            if (!settings.prodScriptsEnabled()) {
                throw new ActionError(
                    "FORBIDDEN_ACTION",
                    "Production scripts are disabled by configuration",
                    ActionExitCodes.FORBIDDEN_TARGET,
                    null
                );
            }
            var args = builtIn
                ? builtInScriptArgs(definition.name(), context)
                : manifestScriptArgs(entry, context);
            return executor.run(
                resolvedPath,
                args,
                context.timeoutSeconds(),
                expectedDigest
            );
        };
        return definition.withExecution(handler, null);
    }

    private ActionHandler runnerHandler(
        ContextRunner task
    ) {
        return context -> {
            try {
                return task.run(context);
            } catch (RunnerError error) {
                throw runnerError(error);
            }
        };
    }

    static ActionError runnerError(RunnerError error) {
        if (
            "RUNNER_FORBIDDEN_TARGET".equals(error.code())
                || "RUNNER_FORBIDDEN".equals(error.code())
        ) {
            return new ActionError(
                "FORBIDDEN_TARGET",
                error.getMessage(),
                ActionExitCodes.FORBIDDEN_TARGET,
                error.details()
            );
        }
        if ("RUNNER_INVALID_TARGET".equals(error.code())) {
            return new ActionError(
                "VALIDATION_ERROR",
                error.getMessage(),
                ActionExitCodes.VALIDATION,
                error.details()
            );
        }
        if ("RUNNER_TIMEOUT".equals(error.code())) {
            return new ActionError(
                "TIMEOUT",
                error.getMessage(),
                ActionExitCodes.TIMEOUT,
                null
            );
        }
        var details = new LinkedHashMap<String, Object>();
        details.put("runner_code", error.code());
        details.putAll(error.detailsMap());
        return new ActionError(
            "EXECUTION_FAILED",
            error.getMessage(),
            ActionExitCodes.EXECUTION_FAILED,
            details
        );
    }

    private static String requiredString(ActionContext context, String key) {
        var value = context.params().get(key);
        if (value == null) {
            throw new ActionError(
                "VALIDATION_ERROR",
                "Action params missing required field: " + key,
                ActionExitCodes.VALIDATION,
                null
            );
        }
        return String.valueOf(value);
    }

    private static int tailValue(ActionContext context, int fallback) {
        var value = context.params().get("tail");
        return value instanceof Number number
            ? number.intValue()
            : fallback;
    }

    private static List<String> builtInScriptArgs(
        String action,
        ActionContext context
    ) {
        var params = context.params();
        return switch (action) {
            case "notify.send" -> List.of(
                requiredString(context, "level"),
                requiredString(context, "title"),
                requiredString(context, "content")
            );
            case "deploy.run" -> truthy(params.get("init"))
                ? List.of("--init")
                : List.of();
            case "certbot.init" -> truthy(params.get("staging"))
                ? List.of("staging")
                : List.of();
            case "firewall.cloudflare_sync" -> List.of();
            case "mihomo.upgrade" -> {
                var args = new ArrayList<String>();
                if (truthy(params.get("mihomo_version"))) {
                    args.add("--mihomo");
                    args.add(String.valueOf(params.get("mihomo_version")));
                }
                if (truthy(params.get("ui_version"))) {
                    args.add("--ui");
                    args.add(String.valueOf(params.get("ui_version")));
                }
                if (truthy(params.get("check_only"))) {
                    args.add("--check-only");
                }
                yield List.copyOf(args);
            }
            default -> List.of();
        };
    }

    private static List<String> manifestScriptArgs(
        ManifestScript entry,
        ActionContext context
    ) {
        if (entry == null || entry.argv() == null) {
            throw new ActionError(
                "VALIDATION_ERROR",
                "Manifest script arguments are not configured",
                ActionExitCodes.VALIDATION,
                null
            );
        }
        var args = new ArrayList<String>();
        for (var item : entry.argv()) {
            if (item instanceof ManifestArgvItem.Literal literal) {
                args.add(literal.value());
                continue;
            }
            var argument = (ManifestArgvItem.Argument) item;
            if (argument.condition() != null) {
                if (truthy(context.params().get(argument.condition()))) {
                    args.add(argument.flag());
                }
                continue;
            }
            if (
                argument.param() == null
                    || !context.params().containsKey(argument.param())
            ) {
                continue;
            }
            var value = context.params().get(argument.param());
            if (
                value == null
                    || Boolean.FALSE.equals(value)
                    || "".equals(value)
            ) {
                continue;
            }
            if (argument.flag() != null && !argument.flag().isEmpty()) {
                args.add(argument.flag());
                if (Boolean.TRUE.equals(value)) {
                    continue;
                }
            }
            if (value instanceof Boolean bool) {
                if (argument.flag() == null) {
                    args.add(bool ? "true" : "false");
                }
                continue;
            }
            args.add(String.valueOf(value));
        }
        return List.copyOf(args);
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
        if (value instanceof Collection<?> collection) {
            return !collection.isEmpty();
        }
        if (value instanceof Map<?, ?> map) {
            return !map.isEmpty();
        }
        return true;
    }

    private static boolean notBlank(String value) {
        return value != null && !value.isBlank();
    }

    @FunctionalInterface
    private interface ContextRunner {

        Map<String, Object> run(ActionContext context);
    }
}
