package dev.lanshi.aiops.infrastructure.execution.action_wrapper;

import static org.assertj.core.api.Assertions.assertThat;

import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.json.JsonMapper;

class ActionPreflightTest {

    @TempDir
    Path tempDir;

    private Path write(String name, String content) throws Exception {
        var path = tempDir.resolve(name);
        Files.createDirectories(path.getParent());
        Files.writeString(path, content);
        return path;
    }

    private Path writeManifest() throws Exception {
        var script = tempDir.resolve("echo.sh");
        Files.writeString(
            script,
            "#!/usr/bin/env bash\ntouch " + tempDir.resolve("executed.marker")
                + "\nexit 0\n"
        );
        return write(
            "manifest.yaml",
            """
            schema_version: 1
            scripts:
              - action: test.echo
                script: %s
                sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
                reference: scripts/echo.sh
                source: preflight-test
                category: test
                description: preflight echo
                timeout_seconds: 5
                risk_level: medium
                requires_human: true
                auto_execute: false
                read_only: false
                deduplicate: true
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
              - action: test.strict
                script: %s
                reference: scripts/echo.sh
                risk_level: low
                requires_human: false
                auto_execute: false
                read_only: true
                schema:
                  type: object
                  properties:
                    value:
                      type: string
                  required: [value]
                  additionalProperties: false
                argv:
                  - param: value
            """.formatted(script, script)
        );
    }

    private static Map<String, Object> payload(
        String action,
        String target,
        Object params
    ) {
        var body = new LinkedHashMap<String, Object>();
        body.put(
            "incident_id",
            "INC-2026-PREFLIGHT"
        );
        body.put("action", action);
        body.put("target", target);
        body.put("params", params);
        return body;
    }

    private static Settings settings(Map<String, String> overrides) {
        var env = new LinkedHashMap<String, String>();
        env.put("AIOPS_ALLOWED_TARGETS", "local");
        env.putAll(overrides);
        return Settings.fromEnv(env);
    }

    private static JsonCodec codec() {
        return new JsonCodec(JsonMapper.builder().build());
    }

    @Test
    void validatesPayloadWithoutExecuting() throws Exception {
        var manifest = writeManifest();
        var preflight = new ActionPreflight(
            settings(Map.of("AIOPS_SCRIPT_MANIFEST", manifest.toString()))
        );
        var result = preflight.validatePayload(
            payload(
                "test.echo",
                "local",
                Map.of("message", "hello")
            )
        );
        assertThat(result.exitCode()).isZero();
        var output = result.output();
        assertThat(output.keySet()).containsExactlyInAnyOrder(
            "success",
            "incident_id",
            "action",
            "target",
            "result",
            "error",
            "duration_ms"
        );
        assertThat(output)
            .containsEntry("success", true)
            .containsEntry("incident_id", "INC-2026-PREFLIGHT")
            .containsEntry("action", "test.echo")
            .containsEntry("target", "local")
            .containsEntry("error", null);
        @SuppressWarnings("unchecked")
        var validation = (Map<String, Object>) output.get("result");
        assertThat(validation)
            .containsEntry("valid", true)
            .containsEntry("would_execute", false)
            .containsEntry("action", "test.echo")
            .containsEntry("machine_id", null)
            .containsEntry("risk_level", "medium")
            .containsEntry("requires_human", true)
            .containsEntry("auto_execute", false)
            .containsEntry("read_only", false)
            .containsEntry("deduplicate", true)
            .containsEntry("timeout_seconds", 5.0)
            .containsEntry("category", "test")
            .containsEntry("source_script", "scripts/echo.sh");
        assertThat((Double) output.get("duration_ms")).isGreaterThanOrEqualTo(0.0);
        assertThat(tempDir.resolve("executed.marker")).doesNotExist();

        var strict = preflight.validatePayload(
            payload(
                "test.strict",
                "local",
                Map.of("value", "ok")
            )
        );
        assertThat(strict.exitCode()).isZero();
        @SuppressWarnings("unchecked")
        var strictResult = (Map<String, Object>) strict.output().get("result");
        assertThat(strictResult)
            .containsEntry("read_only", true)
            .containsEntry("source_script", "scripts/echo.sh");
    }

    @Test
    void rejectsInvalidPayloadsWithContractCodes() throws Exception {
        var manifest = writeManifest();
        var preflight = new ActionPreflight(
            settings(Map.of("AIOPS_SCRIPT_MANIFEST", manifest.toString()))
        );
        var jsonCodec = codec();

        var extraTopLevel = payload(
            "test.echo",
            "local",
            Map.of("message", "hi")
        );
        extraTopLevel.put("extra", "nope");
        var invalid = preflight.validatePayload(extraTopLevel);
        assertThat(invalid.exitCode()).isEqualTo(ActionExitCodes.VALIDATION);
        assertThat(invalid.output()).containsEntry("success", false);
        @SuppressWarnings("unchecked")
        var invalidError = (Map<String, Object>) invalid.output().get("error");
        assertThat(invalidError).containsEntry("code", "VALIDATION_ERROR");
        assertThat(invalidError.get("details")).isInstanceOf(Map.class);
        @SuppressWarnings("unchecked")
        var details = (Map<String, Object>) invalidError.get("details");
        assertThat((List<String>) details.get("extra")).contains("extra");
        assertThat((List<String>) details.get("missing")).isEmpty();

        var missing = preflight.validatePayload(
            Map.of("incident_id", "INC-1", "action", "test.echo")
        );
        assertThat(missing.exitCode()).isEqualTo(ActionExitCodes.VALIDATION);
        assertThat(missing.output().get("success")).isEqualTo(false);

        var extraParam = preflight.validatePayload(
            payload(
                "test.echo",
                "local",
                Map.of("message", "hi", "extra", 1)
            )
        );
        assertThat(extraParam.exitCode()).isEqualTo(ActionExitCodes.VALIDATION);
        assertThat(errorCode(extraParam)).isEqualTo("VALIDATION_ERROR");

        var wrongType = preflight.validatePayload(
            payload(
                "test.echo",
                "local",
                Map.of("message", 5)
            )
        );
        assertThat(wrongType.exitCode()).isEqualTo(ActionExitCodes.VALIDATION);
        assertThat(errorPath(wrongType)).isEqualTo("message");

        var emptyMessage = preflight.validatePayload(
            payload(
                "test.echo",
                "local",
                Map.of("message", "")
            )
        );
        assertThat(emptyMessage.exitCode()).isEqualTo(
            ActionExitCodes.VALIDATION
        );
        assertThat(errorPath(emptyMessage)).isEqualTo("message");

        var unsafe = preflight.validatePayload(
            payload(
                "test.strict",
                "local",
                Map.of("value", "a;rm -rf /")
            )
        );
        assertThat(unsafe.exitCode()).isEqualTo(ActionExitCodes.VALIDATION);
        assertThat(errorCode(unsafe)).isEqualTo("VALIDATION_ERROR");
        assertThat(errorPath(unsafe)).isEqualTo("value");
        assertThat(jsonCodec.write(unsafe.output())).doesNotContain("rm -rf");

        var nul = preflight.validatePayload(
            payload(
                "test.echo",
                "local",
                Map.of("message", "a\u0000b")
            )
        );
        assertThat(nul.exitCode()).isEqualTo(ActionExitCodes.VALIDATION);
        assertThat(errorPath(nul)).isEqualTo("message");

        var shellTarget = preflight.validatePayload(
            payload(
                "test.echo",
                "local;id",
                Map.of("message", "hi")
            )
        );
        assertThat(shellTarget.exitCode()).isEqualTo(
            ActionExitCodes.VALIDATION
        );
        assertThat(errorCode(shellTarget)).isEqualTo("VALIDATION_ERROR");

        var freeText = preflight.validatePayload(
            payload(
                "test.echo",
                "local",
                Map.of("message", "hello; $not-shell")
            )
        );
        assertThat(freeText.exitCode()).isZero();
        assertThat(freeText.output().get("success")).isEqualTo(true);

        var unknown = preflight.validatePayload(
            payload(
                "missing.action",
                "local",
                Map.of("message", "hi")
            )
        );
        assertThat(unknown.exitCode()).isEqualTo(
            ActionExitCodes.UNKNOWN_ACTION
        );
        assertThat(errorCode(unknown)).isEqualTo("UNKNOWN_ACTION");

        var forbidden = preflight.validatePayload(
            payload(
                "test.echo",
                "remote.example.invalid",
                Map.of("message", "hi")
            )
        );
        assertThat(forbidden.exitCode()).isEqualTo(
            ActionExitCodes.FORBIDDEN_TARGET
        );
        assertThat(errorCode(forbidden)).isEqualTo("FORBIDDEN_TARGET");

        var badJson = preflight.validateStdin("{not-json");
        assertThat(badJson.exitCode()).isEqualTo(
            ActionExitCodes.VALIDATION
        );
        assertThat(errorCode(badJson)).isEqualTo("VALIDATION_ERROR");
        assertThat(badJson.output()).containsEntry(
            "success",
            false
        );
        assertThat(badJson.output().keySet()).containsExactlyInAnyOrder(
            "success",
            "incident_id",
            "action",
            "target",
            "result",
            "error",
            "duration_ms"
        );

        var empty = preflight.validateStdin("");
        assertThat(empty.exitCode()).isEqualTo(ActionExitCodes.VALIDATION);
        assertThat(errorCode(empty)).isEqualTo("VALIDATION_ERROR");

        var notObject = preflight.validateStdin("[]");
        assertThat(notObject.exitCode()).isEqualTo(
            ActionExitCodes.VALIDATION
        );
        assertThat(errorMessage(notObject)).isEqualTo(
            "Input must be a JSON object"
        );

        var validJson = preflight.validateStdin(
            jsonCodec.write(
                payload(
                    "test.echo",
                    "local",
                    Map.of("message", "hello")
                )
            )
        );
        assertThat(validJson.exitCode()).isZero();
        assertThat(validJson.output().get("success")).isEqualTo(true);
    }

    @Test
    void routesMachineTargetsAndRejectsDisabledMachines() throws Exception {
        var manifest = writeManifest();
        var registry = write(
            "machines.yaml",
            """
            schema_version: 1
            machines:
              - machine_id: host-a
                name: host-a
                address: host-a.example.invalid
                transport: local
                aliases: [alias-a]
                manifest: %s
              - machine_id: host-off
                name: host-off
                address: host-off.example.invalid
                transport: local
                enabled: false
                manifest: %s
            """.formatted(manifest, manifest)
        );
        var settings = settings(
            Map.of(
                "AIOPS_SCRIPT_MANIFEST",
                "",
                "AIOPS_MACHINE_REGISTRY",
                registry.toString(),
                "AIOPS_ALLOWED_TARGETS",
                "local,localhost"
            )
        );
        var preflight = new ActionPreflight(settings);

        var routed = preflight.validatePayload(
            payload(
                "test.echo",
                "alias-a",
                Map.of("message", "hello")
            )
        );
        assertThat(routed.exitCode()).isZero();
        assertThat(routed.output()).containsEntry("target", "alias-a");
        @SuppressWarnings("unchecked")
        var routedResult = (Map<String, Object>) routed.output().get("result");
        assertThat(routedResult)
            .containsEntry("machine_id", "host-a")
            .containsEntry("source_script", "scripts/echo.sh");

        var disabled = preflight.validatePayload(
            payload(
                "test.echo",
                "host-off",
                Map.of("message", "hello")
            )
        );
        assertThat(disabled.exitCode()).isEqualTo(
            ActionExitCodes.FORBIDDEN_TARGET
        );
        assertThat(errorCode(disabled)).isEqualTo("FORBIDDEN_TARGET");
        @SuppressWarnings("unchecked")
        var disabledDetails = (Map<String, Object>) (
            (Map<String, Object>) disabled.output().get("error")
        ).get("details");
        assertThat(disabledDetails)
            .containsEntry("machine_id", "host-off");

        var builtInOnMachine = preflight.validatePayload(
            payload(
                "service.restart",
                "host-a",
                Map.of("service", "nginx")
            )
        );
        assertThat(builtInOnMachine.exitCode()).isZero();
        @SuppressWarnings("unchecked")
        var builtInResult = (Map<String, Object>) builtInOnMachine
            .output()
            .get("result");
        assertThat(builtInResult).containsEntry("machine_id", "host-a");

        var scriptNotOnMachine = preflight.validatePayload(
            payload(
                "notify.send",
                "host-a",
                Map.of(
                    "level",
                    "info",
                    "title",
                    "hello",
                    "content",
                    "world"
                )
            )
        );
        assertThat(scriptNotOnMachine.exitCode()).isEqualTo(
            ActionExitCodes.UNKNOWN_ACTION
        );
        assertThat(errorMessage(scriptNotOnMachine))
            .contains("Action is not registered for machine host-a");
    }

    @Test
    void supportsHostCatalogAndMachineRegistryFallback() throws Exception {
        var catalog = write(
            "host-catalog.yaml",
            """
            schema_version: 1
            roots: [scripts]
            actions:
              - action: test.catalog
                script: scripts/catalog.sh
                reference: scripts/catalog.sh
                schema:
                  type: object
                  properties:
                    message:
                      type: string
                  additionalProperties: false
                argv:
                  - param: message
            ignored:
              - pattern: "*.bak"
                category: ignored
                reason: backup
            """
        );
        var registry = write(
            "machines.yaml",
            """
            schema_version: 1
            machines:
              - machine_id: local-host
                name: Local Host
                transport: local
            """
        );
        var preflight = new ActionPreflight(
            settings(
                Map.of(
                    "AIOPS_HOST_CATALOG",
                    catalog.toString(),
                    "AIOPS_SCRIPT_MANIFEST",
                    "",
                    "AIOPS_MACHINE_REGISTRY",
                    registry.toString(),
                    "AIOPS_ALLOWED_TARGETS",
                    "local,localhost"
                )
            )
        );
        var fallback = preflight.validatePayload(
            payload(
                "test.catalog",
                "local-host",
                Map.of("message", "hello")
            )
        );
        assertThat(fallback.exitCode()).isZero();
        @SuppressWarnings("unchecked")
        var fallbackResult = (Map<String, Object>) fallback
            .output()
            .get("result");
        assertThat(fallbackResult).containsEntry("machine_id", "local-host");

        var global = new ActionPreflight(
            settings(
                Map.of(
                    "AIOPS_HOST_CATALOG",
                    catalog.toString(),
                    "AIOPS_SCRIPT_MANIFEST",
                    "",
                    "AIOPS_ALLOWED_TARGETS",
                    "local,localhost"
                )
            )
        );
        var globalResult = global.validatePayload(
            payload(
                "test.catalog",
                "local",
                Map.of("message", "hello")
            )
        );
        assertThat(globalResult.exitCode()).isZero();
    }

    private static String errorCode(ActionPreflight.Result result) {
        return String.valueOf(errorMap(result).get("code"));
    }

    private static String errorMessage(ActionPreflight.Result result) {
        return String.valueOf(errorMap(result).get("message"));
    }

    private static String errorPath(ActionPreflight.Result result) {
        var details = errorMap(result).get("details");
        if (details instanceof Map<?, ?> map) {
            return String.valueOf(map.get("path"));
        }
        return "";
    }

    private static Map<?, ?> errorMap(ActionPreflight.Result result) {
        return (Map<?, ?>) result.output().get("error");
    }
}
