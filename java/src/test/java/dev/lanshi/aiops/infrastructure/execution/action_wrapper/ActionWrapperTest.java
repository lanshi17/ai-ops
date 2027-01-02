package dev.lanshi.aiops.infrastructure.execution.action_wrapper;

import static org.assertj.core.api.Assertions.assertThat;

import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.execution.manifest.FileHashes;
import dev.lanshi.aiops.infrastructure.execution.registry.ActionDefinition;
import dev.lanshi.aiops.infrastructure.execution.registry.ActionHandler;
import dev.lanshi.aiops.infrastructure.execution.registry.ActionHealthCheck;
import dev.lanshi.aiops.infrastructure.execution.registry.ActionRegistry;
import dev.lanshi.aiops.infrastructure.execution.runners.CommandResult;
import dev.lanshi.aiops.infrastructure.execution.runners.CommandRunner;
import dev.lanshi.aiops.infrastructure.execution.runners.DockerRunner;
import dev.lanshi.aiops.infrastructure.execution.runners.KubernetesRunner;
import dev.lanshi.aiops.infrastructure.execution.runners.LinuxRunner;
import dev.lanshi.aiops.infrastructure.execution.runners.RemoteSshClientFactory;
import dev.lanshi.aiops.infrastructure.execution.runners.SshClient;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.json.JsonMapper;

class ActionWrapperTest {

    private static final Set<String> OUTPUT_KEYS = Set.of(
        "success",
        "incident_id",
        "action",
        "target",
        "result",
        "error",
        "duration_ms"
    );

    @TempDir
    Path tempDir;

    private static Settings settings(Map<String, String> overrides) {
        var env = new LinkedHashMap<String, String>();
        env.put("AIOPS_ALLOWED_TARGETS", "local,localhost");
        env.put("AIOPS_ACTION_STATE_DB", "");
        env.put("AIOPS_SCRIPT_MANIFEST", "");
        env.put("AIOPS_HOST_CATALOG", "");
        env.put("AIOPS_MACHINE_REGISTRY", "");
        env.putAll(overrides);
        return Settings.fromEnv(env);
    }

    private static Map<String, Object> payload(
        String action,
        String target,
        Object params
    ) {
        var body = new LinkedHashMap<String, Object>();
        body.put("incident_id", "INC-2026-TEST0001");
        body.put("action", action);
        body.put("target", target);
        body.put("params", params);
        return body;
    }

    private static Map<String, Object> echoSchema() {
        var properties = new LinkedHashMap<String, Object>();
        var message = new LinkedHashMap<String, Object>();
        message.put("type", "string");
        message.put("minLength", 1);
        message.put("maxLength", 100);
        properties.put("message", message);
        var count = new LinkedHashMap<String, Object>();
        count.put("type", "integer");
        count.put("minimum", 1);
        count.put("maximum", 5);
        properties.put("count", count);
        var schema = new LinkedHashMap<String, Object>();
        schema.put("type", "object");
        schema.put("properties", properties);
        schema.put("required", List.of("message"));
        schema.put("additionalProperties", false);
        return schema;
    }

    private static ActionDefinition definition(
        String name,
        Map<String, Object> schema,
        String riskLevel,
        boolean readOnly,
        boolean deduplicate,
        double timeoutSeconds,
        Set<String> freeTextFields,
        boolean legacyRollbackExempt,
        String rollbackAction,
        ActionHandler handler,
        ActionHealthCheck healthCheck
    ) {
        return new ActionDefinition(
            name,
            name,
            schema,
            riskLevel,
            true,
            false,
            readOnly,
            deduplicate,
            timeoutSeconds,
            healthCheck != null,
            "test",
            null,
            rollbackAction,
            null,
            null,
            null,
            freeTextFields,
            legacyRollbackExempt,
            handler,
            healthCheck
        );
    }

    private ActionIdempotencyStore newStore(String name) {
        return new ActionIdempotencyStore(
            tempDir.resolve(name).toString()
        );
    }

    @Test
    void successOutputContractAndDuplicateIdempotency() {
        var calls = new AtomicInteger();
        AtomicInteger handlerCalls = calls;
        ActionHandler handler = context -> {
            int count = handlerCalls.incrementAndGet();
            var result = new LinkedHashMap<String, Object>();
            result.put("echo", context.params().get("message"));
            result.put("calls", count);
            return result;
        };
        var registry = new ActionRegistry();
        registry.register(
            definition(
                "test.echo",
                echoSchema(),
                "medium",
                false,
                true,
                2.0,
                Set.of(),
                false,
                null,
                handler,
                null
            )
        );
        var store = newStore("echo.db");
        try (
            var wrapper = new ActionWrapper(
                registry,
                settings(Map.of()),
                store
            )
        ) {
            var body = payload(
                "test.echo",
                "local",
                Map.of("message", "hello")
            );
            var result = wrapper.execute(body);
            assertThat(result.exitCode()).isZero();
            assertThat(result.output().keySet()).isEqualTo(OUTPUT_KEYS);
            assertThat(result.output())
                .containsEntry("success", true)
                .containsEntry("incident_id", "INC-2026-TEST0001")
                .containsEntry("action", "test.echo")
                .containsEntry("target", "local")
                .containsEntry("error", null);
            @SuppressWarnings("unchecked")
            var outputResult = (Map<String, Object>) result
                .output()
                .get("result");
            assertThat(outputResult)
                .containsEntry("echo", "hello")
                .containsEntry("calls", 1);
            assertThat(result.output().get("duration_ms"))
                .isInstanceOf(Number.class);
            assertThat((Double) result.output().get("duration_ms"))
                .isGreaterThanOrEqualTo(0.0);

            var duplicate = wrapper.execute(body);
            assertThat(duplicate.exitCode()).isZero();
            assertThat(duplicate.output().get("success")).isEqualTo(true);
            @SuppressWarnings("unchecked")
            var duplicateResult = (Map<String, Object>) duplicate
                .output()
                .get("result");
            assertThat(duplicateResult)
                .containsEntry("duplicate", true)
                .containsEntry("calls", 1);
            assertThat(handlerCalls).hasValue(1);

            var changed = wrapper.execute(
                payload(
                    "test.echo",
                    "local",
                    Map.of("message", "changed")
                )
            );
            assertThat(changed.exitCode()).isZero();
            assertThat(handlerCalls).hasValue(2);
        } finally {
            store.close();
        }
    }

    @Test
    void validationErrorsCodesAndFreeTextSafety() {
        var registry = new ActionRegistry();
        registry.register(
            definition(
                "test.echo",
                echoSchema(),
                "medium",
                false,
                true,
                2.0,
                Set.of(),
                false,
                null,
                context -> Map.of(
                    "echo",
                    context.params().get("message")
                ),
                null
            )
        );
        var unsafeSchema = new LinkedHashMap<String, Object>();
        unsafeSchema.put("type", "object");
        unsafeSchema.put(
            "properties",
            Map.of("arg", Map.of("type", "string"))
        );
        unsafeSchema.put("required", List.of("arg"));
        unsafeSchema.put("additionalProperties", false);
        registry.register(
            definition(
                "test.unsafe",
                unsafeSchema,
                "medium",
                false,
                false,
                1.0,
                Set.of(),
                false,
                null,
                context -> Map.of("ok", true),
                null
            )
        );
        var freeSchema = new LinkedHashMap<String, Object>();
        freeSchema.put("type", "object");
        freeSchema.put(
            "properties",
            Map.of("text", Map.of("type", "string"))
        );
        freeSchema.put("required", List.of("text"));
        freeSchema.put("additionalProperties", false);
        registry.register(
            definition(
                "test.free",
                freeSchema,
                "medium",
                true,
                false,
                1.0,
                Set.of("text"),
                false,
                null,
                context -> Map.of("text", context.params().get("text")),
                null
            )
        );
        var store = newStore("validation.db");
        try (
            var wrapper = new ActionWrapper(
                registry,
                settings(Map.of()),
                store
            )
        ) {
            var invalid = payload(
                "test.echo",
                "local",
                Map.of("message", "hello")
            );
            invalid.put("extra", "nope");
            var invalidResult = wrapper.execute(invalid);
            assertThat(invalidResult.exitCode()).isEqualTo(2);
            assertThat(invalidResult.output().keySet()).isEqualTo(
                OUTPUT_KEYS
            );
            assertThat(errorCode(invalidResult)).isEqualTo(
                "VALIDATION_ERROR"
            );

            var missingResult = wrapper.execute(
                Map.of("incident_id", "INC-1", "action", "test.echo")
            );
            assertThat(missingResult.exitCode()).isEqualTo(2);

            var unknown = wrapper.execute(
                payload(
                    "missing.action",
                    "local",
                    Map.of("message", "hi")
                )
            );
            assertThat(unknown.exitCode()).isEqualTo(3);
            assertThat(errorCode(unknown)).isEqualTo("UNKNOWN_ACTION");

            var forbidden = wrapper.execute(
                payload(
                    "test.echo",
                    "prod-db-1",
                    Map.of("message", "hi")
                )
            );
            assertThat(forbidden.exitCode()).isEqualTo(4);
            assertThat(errorCode(forbidden)).isEqualTo(
                "FORBIDDEN_TARGET"
            );

            var extraParams = wrapper.execute(
                payload(
                    "test.echo",
                    "local",
                    Map.of("message", "hi", "extra", 1)
                )
            );
            assertThat(extraParams.exitCode()).isEqualTo(2);
            assertThat(errorCode(extraParams)).isEqualTo(
                "VALIDATION_ERROR"
            );

            var wrongType = wrapper.execute(
                payload(
                    "test.echo",
                    "local",
                    Map.of("message", "hi", "count", "x")
                )
            );
            assertThat(wrongType.exitCode()).isEqualTo(2);
            assertThat(errorCode(wrongType)).isEqualTo(
                "VALIDATION_ERROR"
            );

            var shell = wrapper.execute(
                payload(
                    "test.unsafe",
                    "local",
                    Map.of("arg", "x; rm -rf /")
                )
            );
            assertThat(shell.exitCode()).isEqualTo(2);
            assertThat(errorCode(shell)).isEqualTo("VALIDATION_ERROR");
            assertThat(shell.output().toString()).doesNotContain(
                "rm -rf"
            );

            var free = wrapper.execute(
                payload(
                    "test.free",
                    "local",
                    Map.of("text", "hello; $not-shell")
                )
            );
            assertThat(free.exitCode()).isZero();
            assertThat(free.output().get("success")).isEqualTo(true);

            var badJson = wrapper.executeStdin("{not json");
            assertThat(badJson.exitCode()).isEqualTo(2);
            assertThat(errorCode(badJson)).isEqualTo(
                "VALIDATION_ERROR"
            );
            assertThat(badJson.output().keySet()).isEqualTo(
                OUTPUT_KEYS
            );
            var empty = wrapper.executeStdin("");
            assertThat(empty.exitCode()).isEqualTo(2);
            assertThat(errorCode(empty)).isEqualTo("VALIDATION_ERROR");
        } finally {
            store.close();
        }
    }

    @Test
    void timeoutFailureHealthCheckCancellationAndRollback() {
        var registry = new ActionRegistry();
        var emptySchema = Map.<String, Object>of(
            "type",
            "object",
            "properties",
            Map.of(),
            "additionalProperties",
            false
        );
        registry.register(
            definition(
                "test.slow",
                emptySchema,
                "medium",
                false,
                false,
                0.1,
                Set.of(),
                false,
                null,
                context -> {
                    try {
                        Thread.sleep(500);
                    } catch (InterruptedException exception) {
                        Thread.currentThread().interrupt();
                    }
                    return Map.of("done", true);
                },
                null
            )
        );
        var failCalls = new AtomicInteger();
        registry.register(
            definition(
                "test.fail",
                emptySchema,
                "medium",
                false,
                true,
                1.0,
                Set.of(),
                false,
                null,
                context -> {
                    failCalls.incrementAndGet();
                    throw new ActionError(
                        "SCRIPT_FAILED",
                        "boom",
                        ActionExitCodes.EXECUTION_FAILED,
                        Map.of("exit_code", 7)
                    );
                },
                null
            )
        );
        registry.register(
            definition(
                "test.health",
                emptySchema,
                "medium",
                false,
                false,
                1.0,
                Set.of(),
                false,
                null,
                context -> Map.of("ran", true),
                context -> Map.of(
                    "healthy",
                    false,
                    "state",
                    "failed"
                )
            )
        );
        var echoCalls = new AtomicInteger();
        registry.register(
            definition(
                "test.echo",
                echoSchema(),
                "medium",
                false,
                false,
                1.0,
                Set.of(),
                false,
                null,
                context -> {
                    echoCalls.incrementAndGet();
                    return Map.of("ok", true);
                },
                null
            )
        );
        registry.register(
            definition(
                "high.action",
                emptySchema,
                "high",
                false,
                false,
                1.0,
                Set.of(),
                false,
                null,
                context -> Map.of("ok", true),
                null
            )
        );
        registry.register(
            definition(
                "high.safe",
                emptySchema,
                "high",
                false,
                false,
                1.0,
                Set.of(),
                true,
                null,
                context -> Map.of("ok", true),
                null
            )
        );
        var store = newStore("failure.db");
        try (
            var wrapper = new ActionWrapper(
                registry,
                settings(Map.of()),
                store
            )
        ) {
            var started = System.nanoTime();
            var timeout = wrapper.execute(
                payload("test.slow", "local", Map.of())
            );
            assertThat(timeout.exitCode()).isEqualTo(5);
            assertThat(errorCode(timeout)).isEqualTo("TIMEOUT");
            assertThat((System.nanoTime() - started) / 1_000_000.0)
                .isLessThan(1000.0);

            var failed = wrapper.execute(
                payload("test.fail", "local", Map.of())
            );
            assertThat(failed.exitCode()).isEqualTo(6);
            assertThat(errorCode(failed)).isEqualTo("SCRIPT_FAILED");
            assertThat(errorDetails(failed).get("exit_code"))
                .isEqualTo(7);
            var failedAgain = wrapper.execute(
                payload("test.fail", "local", Map.of())
            );
            assertThat(failedAgain.exitCode()).isEqualTo(6);
            @SuppressWarnings("unchecked")
            var failedAgainResult = (Map<String, Object>) failedAgain
                .output()
                .get("result");
            assertThat(failedAgainResult).containsEntry(
                "duplicate",
                true
            );
            assertThat(failCalls).hasValue(1);

            var unhealthy = wrapper.execute(
                payload("test.health", "local", Map.of())
            );
            assertThat(unhealthy.exitCode()).isEqualTo(6);
            assertThat(unhealthy.output().get("success")).isEqualTo(
                false
            );
            assertThat(errorCode(unhealthy)).isEqualTo(
                "HEALTH_CHECK_FAILED"
            );
            @SuppressWarnings("unchecked")
            var healthResult = (Map<String, Object>) unhealthy
                .output()
                .get("result");
            assertThat(healthResult)
                .containsEntry("ran", true)
                .containsKey("health_check");

            var cancelled = wrapper.execute(
                payload(
                    "test.echo",
                    "local",
                    Map.of("message", "hello")
                ),
                () -> true
            );
            assertThat(cancelled.exitCode()).isEqualTo(8);
            assertThat(errorCode(cancelled)).isEqualTo("CANCELLED");
            assertThat(echoCalls).hasValue(0);

            var rollback = wrapper.execute(
                payload("high.action", "local", Map.of())
            );
            assertThat(rollback.exitCode()).isEqualTo(2);
            assertThat(errorCode(rollback)).isEqualTo(
                "ROLLBACK_NOT_DEFINED"
            );
            var safe = wrapper.execute(
                payload("high.safe", "local", Map.of())
            );
            assertThat(safe.exitCode()).isZero();
        } finally {
            store.close();
        }
    }

    @Test
    void executesManifestAndBuiltinScriptsWithRedactionAndIdempotency()
        throws Exception {
        var repo = tempDir.resolve("repo");
        var scripts = repo.resolve("scripts");
        Files.createDirectories(scripts);
        var argsLog = tempDir.resolve("notify-args.log");
        var notifyScript = scripts.resolve("notify.sh");
        var notifyContent = """
            #!/usr/bin/env bash
            printf '%%s\\n' "$@" > "%s"
            echo notified
            exit 0
            """.formatted(argsLog);
        Files.writeString(notifyScript, notifyContent);
        var store = newStore("scripts.db");
        try (
            var wrapper = new ActionWrapper(
                settings(
                    Map.of(
                        "AIOPS_REPOSITORY_ROOT",
                        repo.toString()
                    )
                ),
                store
            )
        ) {
            var marker = tempDir.resolve("should-not-exist.marker");
            var title = "Hello; $(touch " + marker + ")";
            var content = "line with $HOME and ; echo safe";
            var body = payload(
                "notify.send",
                "local",
                Map.of(
                    "level",
                    "info",
                    "title",
                    title,
                    "content",
                    content
                )
            );
            var result = wrapper.execute(body);
            assertThat(result.exitCode()).isZero();
            @SuppressWarnings("unchecked")
            var outputResult = (Map<String, Object>) result
                .output()
                .get("result");
            assertThat(outputResult)
                .containsEntry("script", "notify.sh")
                .containsEntry("exit_code", 0)
                .containsEntry("stdout_summary", "notified\n");
            assertThat(Files.readAllLines(argsLog)).containsExactly(
                "info",
                title,
                content
            );
            assertThat(marker).doesNotExist();

            var duplicate = wrapper.execute(body);
            assertThat(duplicate.exitCode()).isZero();
            @SuppressWarnings("unchecked")
            var duplicateResult = (Map<String, Object>) duplicate
                .output()
                .get("result");
            assertThat(duplicateResult).containsEntry(
                "duplicate",
                true
            );
            assertThat(Files.readAllLines(argsLog)).hasSize(3);
        } finally {
            store.close();
        }

        var localScript = tempDir.resolve("local-echo.sh");
        var localContent = """
            #!/usr/bin/env bash
            printf 'argc=%s\\n' "$#"
            printf 'arg=%s\\n' "$1"
            """;
        Files.writeString(localScript, localContent);
        var digest = FileHashes.sha256(localScript);
        var manifest = tempDir.resolve("manifest.yaml");
        Files.writeString(
            manifest,
            """
            schema_version: 1
            scripts:
              - action: test.echo
                script: %s
                sha256: %s
                reference: scripts/local-echo.sh
                source: local-test
                category: test
                description: local echo
                risk_level: low
                requires_human: false
                auto_execute: false
                read_only: true
                deduplicate: false
                timeout_seconds: 5
                free_text_fields: [message]
                schema:
                  type: object
                  properties:
                    message:
                      type: string
                      minLength: 1
                      maxLength: 100
                  required: [message]
                  additionalProperties: false
                argv:
                  - param: message
            """.formatted(localScript, digest)
        );
        var store2 = newStore("manifest.db");
        try (
            var wrapper = new ActionWrapper(
                settings(
                    Map.of(
                        "AIOPS_SCRIPT_MANIFEST",
                        manifest.toString()
                    )
                ),
                store2
            )
        ) {
            var argument = "hello world;$(id)";
            var result = wrapper.execute(
                payload(
                    "test.echo",
                    "local",
                    Map.of("message", argument)
                )
            );
            assertThat(result.exitCode()).isZero();
            @SuppressWarnings("unchecked")
            var outputResult = (Map<String, Object>) result
                .output()
                .get("result");
            assertThat(outputResult)
                .containsEntry("script", "local-echo.sh")
                .containsEntry("exit_code", 0);
            assertThat(
                String.valueOf(outputResult.get("stdout_summary"))
            )
                .contains("argc=1")
                .contains("arg=" + argument);
        } finally {
            store2.close();
        }
    }

    @Test
    void executesRemoteMachineScriptWithAliasIdempotency()
        throws Exception {
        var remoteManifest = tempDir.resolve("remote.yaml");
        Files.writeString(
            remoteManifest,
            """
            schema_version: 1
            scripts:
              - action: test.echo
                script: /opt/aiops/echo.sh
                sha256: %s
                reference: scripts/remote-echo.sh
                source: remote-test
                category: test
                description: remote echo
                risk_level: low
                requires_human: false
                auto_execute: false
                read_only: true
                deduplicate: true
                timeout_seconds: 5
                free_text_fields: [message]
                schema:
                  type: object
                  properties:
                    message:
                      type: string
                  required: [message]
                  additionalProperties: false
                argv:
                  - param: message
            """.formatted("b".repeat(64))
        );
        var registry = tempDir.resolve("machines.yaml");
        Files.writeString(
            registry,
            """
            schema_version: 1
            machines:
              - machine_id: host-a
                name: host-a
                address: host-a.example.invalid
                transport: ssh
                aliases: [prod-a]
                enabled: true
                ssh_user: ops
                ssh_port: 2222
                ssh_key_env: AIOPS_HOST_A_KEY
                manifest: %s
              - machine_id: host-b
                name: host-b
                address: host-b.example.invalid
                transport: ssh
                enabled: false
                manifest: %s
            """.formatted(remoteManifest, remoteManifest)
        );
        var commands = new ArrayList<Map.Entry<String, Double>>();
        var closed = new boolean[] {false};
        var factoryCalls = new ArrayList<String>();
        SshClient sshClient = new SshClient() {
            @Override
            public CommandResult execCommand(
                String command,
                double timeoutSeconds
            ) {
                commands.add(Map.entry(command, timeoutSeconds));
                if (command.startsWith("sha256sum -- ")) {
                    return new CommandResult(
                        0,
                        "b".repeat(64) + "  /opt/aiops/echo.sh\n",
                        ""
                    );
                }
                if (command.startsWith("test -f -- ")) {
                    return new CommandResult(0, "", "");
                }
                if (command.startsWith("cd -- ")) {
                    return new CommandResult(0, "remote ok\n", "");
                }
                throw new AssertionError(command);
            }

            @Override
            public void close() {
                closed[0] = true;
            }
        };
        RemoteSshClientFactory sshFactory = (
            host,
            username,
            keyPath,
            port
        ) -> {
            factoryCalls.add(
                host + "|" + username + "|" + keyPath + "|" + port
            );
            return sshClient;
        };
        var baseSettings = settings(
            Map.of(
                "AIOPS_MACHINE_REGISTRY",
                registry.toString()
            )
        );
        var defaults = ActionExecutionOptions.defaults(baseSettings);
        var options = new ActionExecutionOptions(
            defaults.linuxRunner(),
            defaults.dockerRunner(),
            defaults.kubernetesRunner(),
            defaults.localScriptExecutor(),
            sshFactory,
            Map.of("AIOPS_HOST_A_KEY", "/run/testing/host-a-key")
        );
        var store = newStore("remote.db");
        try (
            var wrapper = new ActionWrapper(
                baseSettings,
                store,
                options
            )
        ) {
            var message = "hello world;$(id)";
            var result = wrapper.execute(
                payload(
                    "test.echo",
                    "prod-a",
                    Map.of("message", message)
                )
            );
            assertThat(result.exitCode()).isZero();
            @SuppressWarnings("unchecked")
            var outputResult = (Map<String, Object>) result
                .output()
                .get("result");
            assertThat(outputResult)
                .containsEntry("script", "echo.sh")
                .containsEntry("stdout_summary", "remote ok\n");
            assertThat(factoryCalls).containsExactly(
                "host-a.example.invalid|ops|/run/testing/host-a-key|2222"
            );
            assertThat(commands).containsExactly(
                Map.entry(
                    "sha256sum -- /opt/aiops/echo.sh",
                    5.0
                ),
                Map.entry(
                    "cd -- /opt && bash /opt/aiops/echo.sh '"
                        + message + "'",
                    5.0
                )
            );
            assertThat(closed[0]).isTrue();

            var duplicate = wrapper.execute(
                payload(
                    "test.echo",
                    "host-a",
                    Map.of("message", message)
                )
            );
            assertThat(duplicate.exitCode()).isZero();
            @SuppressWarnings("unchecked")
            var duplicateResult = (Map<String, Object>) duplicate
                .output()
                .get("result");
            assertThat(duplicateResult)
                .containsEntry("duplicate", true)
                .containsEntry("stdout_summary", "remote ok\n");
            assertThat(duplicate.output()).containsEntry(
                "target",
                "prod-a"
            );
            assertThat(factoryCalls).hasSize(1);
            assertThat(commands).hasSize(2);

            var disabled = wrapper.execute(
                payload(
                    "test.echo",
                    "host-b",
                    Map.of("message", "x")
                )
            );
            assertThat(disabled.exitCode()).isEqualTo(4);
            assertThat(errorCode(disabled)).isEqualTo(
                "FORBIDDEN_TARGET"
            );
            var ghost = wrapper.execute(
                payload(
                    "test.echo",
                    "ghost-host",
                    Map.of("message", "x")
                )
            );
            assertThat(ghost.exitCode()).isEqualTo(4);
            assertThat(factoryCalls).hasSize(1);

            var catalog = wrapper.catalog();
            assertThat(catalog).containsKeys(
                "actions",
                "machines",
                "machine_actions"
            );
            @SuppressWarnings("unchecked")
            var machineActions = (List<Map<String, Object>>) catalog.get(
                "machine_actions"
            );
            assertThat(machineActions)
                .extracting(item -> item.get("machine_id"))
                .contains("host-a");
        } finally {
            store.close();
        }
    }

    @Test
    void builtInServiceActionUsesRunnerAndHealthCheck() {
        CommandRunner healthyCommands = (argv, timeout) -> {
            if (
                argv.size() >= 2
                    && "restart".equals(argv.get(1))
            ) {
                return new CommandResult(0, "restarted", "");
            }
            return new CommandResult(0, "active\n", "");
        };
        CommandRunner unhealthyCommands = (argv, timeout) -> {
            if (
                argv.size() >= 2
                    && "restart".equals(argv.get(1))
            ) {
                return new CommandResult(0, "restarted", "");
            }
            return new CommandResult(3, "failed\n", "");
        };
        var baseSettings = settings(Map.of());
        var healthyOptions = withLinuxRunner(
            baseSettings,
            new LinuxRunner(
                Set.of("localhost", "local"),
                healthyCommands
            )
        );
        var healthyStore = newStore("service-healthy.db");
        try (
            var wrapper = new ActionWrapper(
                baseSettings,
                healthyStore,
                healthyOptions
            )
        ) {
            var result = wrapper.execute(
                payload(
                    "service.restart",
                    "localhost",
                    Map.of("service", "nginx")
                )
            );
            assertThat(result.exitCode()).isZero();
            @SuppressWarnings("unchecked")
            var outputResult = (Map<String, Object>) result
                .output()
                .get("result");
            assertThat(outputResult)
                .containsEntry("service", "nginx")
                .containsKey("health_check");
            @SuppressWarnings("unchecked")
            var health = (Map<String, Object>) outputResult.get(
                "health_check"
            );
            assertThat(health).containsEntry("healthy", true);
        } finally {
            healthyStore.close();
        }

        var unhealthyOptions = withLinuxRunner(
            baseSettings,
            new LinuxRunner(
                Set.of("localhost", "local"),
                unhealthyCommands
            )
        );
        var unhealthyStore = newStore("service-unhealthy.db");
        try (
            var wrapper = new ActionWrapper(
                baseSettings,
                unhealthyStore,
                unhealthyOptions
            )
        ) {
            var result = wrapper.execute(
                payload(
                    "service.restart",
                    "localhost",
                    Map.of("service", "nginx")
                )
            );
            assertThat(result.exitCode()).isEqualTo(6);
            assertThat(errorCode(result)).isEqualTo(
                "HEALTH_CHECK_FAILED"
            );
        } finally {
            unhealthyStore.close();
        }
    }

    private static ActionExecutionOptions withLinuxRunner(
        Settings settings,
        LinuxRunner linuxRunner
    ) {
        var defaults = ActionExecutionOptions.defaults(settings);
        return new ActionExecutionOptions(
            linuxRunner,
            defaults.dockerRunner(),
            defaults.kubernetesRunner(),
            defaults.localScriptExecutor(),
            defaults.sshFactory(),
            defaults.environment()
        );
    }

    private static String errorCode(ActionWrapper.Result result) {
        return String.valueOf(errorMap(result).get("code"));
    }

    private static Map<?, ?> errorDetails(ActionWrapper.Result result) {
        var details = errorMap(result).get("details");
        return details instanceof Map<?, ?> map ? map : Map.of();
    }

    private static Map<?, ?> errorMap(ActionWrapper.Result result) {
        return (Map<?, ?>) result.output().get("error");
    }
}
