package dev.lanshi.aiops.infrastructure.execution.action_wrapper;

import static org.assertj.core.api.Assertions.assertThat;

import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.execution.manifest.FileHashes;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.json.JsonMapper;

class ActionWrapperCliTest {

    @TempDir
    Path tempDir;

    private static JsonCodec codec() {
        return new JsonCodec(JsonMapper.builder().build());
    }

    private Settings settings(
        Path manifest,
        Path stateDb,
        Path marker
    ) throws Exception {
        var env = new LinkedHashMap<String, String>();
        env.put("AIOPS_SCRIPT_MANIFEST", manifest.toString());
        env.put("AIOPS_ALLOWED_TARGETS", "local");
        env.put("AIOPS_ACTION_STATE_DB", stateDb.toString());
        env.put("AIOPS_MACHINE_REGISTRY", "");
        env.put("AIOPS_HOST_CATALOG", "");
        env.put("AIOPS_PROD_SCRIPTS_ENABLED", "true");
        return Settings.fromEnv(env);
    }

    private Path writeManifest(Path marker) throws Exception {
        var script = tempDir.resolve("echo.sh");
        var content = """
            #!/usr/bin/env bash
            printf 'ran\\n' >> "%s"
            exit 0
            """.formatted(marker);
        Files.writeString(script, content);
        var digest = FileHashes.sha256(script);
        var manifest = tempDir.resolve("manifest.yaml");
        Files.writeString(
            manifest,
            """
            schema_version: 1
            scripts:
              - action: test.echo
                script: %s
                sha256: %s
                reference: scripts/echo.sh
                source: preflight-test
                category: test
                description: preflight echo
                risk_level: medium
                requires_human: true
                auto_execute: false
                read_only: false
                deduplicate: true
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
            """.formatted(script, digest)
        );
        return manifest;
    }

    private static Map<String, Object> payload(
        String action,
        String target,
        Object params
    ) {
        var body = new LinkedHashMap<String, Object>();
        body.put("incident_id", "INC-2026-PREFLIGHT");
        body.put("action", action);
        body.put("target", target);
        body.put("params", params);
        return body;
    }

    private record RunResult(
        int exitCode,
        String stdout,
        String stderr
    ) {}

    private static RunResult run(
        String[] args,
        String stdin,
        Settings settings
    ) {
        var output = new ByteArrayOutputStream();
        var error = new ByteArrayOutputStream();
        int code = ActionWrapperCli.run(
            args,
            new ByteArrayInputStream(
                stdin.getBytes(StandardCharsets.UTF_8)
            ),
            new PrintStream(output, true, StandardCharsets.UTF_8),
            new PrintStream(error, true, StandardCharsets.UTF_8),
            settings
        );
        return new RunResult(
            code,
            output.toString(StandardCharsets.UTF_8),
            error.toString(StandardCharsets.UTF_8)
        );
    }

    @Test
    void validateOnlyDoesNotExecuteOrCreateStateDb() throws Exception {
        var marker = tempDir.resolve("executed.marker");
        var stateDb = tempDir.resolve("state.db");
        var manifest = writeManifest(marker);
        var settings = settings(manifest, stateDb, marker);
        var inputFile = tempDir.resolve("input.json");
        Files.writeString(
            inputFile,
            codec().write(
                payload(
                    "test.echo",
                    "local",
                    Map.of("message", "hello")
                )
            )
        );
        var result = run(
            new String[] {
                "--validate-only",
                "--input",
                inputFile.toString()
            },
            "",
            settings
        );
        assertThat(result.exitCode()).isZero();
        var output = codec().readMap(result.stdout().strip());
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
            .containsEntry("requires_human", true);
        assertThat(marker).doesNotExist();
        assertThat(stateDb).doesNotExist();

        var stdinResult = run(
            new String[] {"--validate-only"},
            codec().write(
                payload(
                    "test.echo",
                    "local",
                    Map.of("message", "hello")
                )
            ),
            settings
        );
        assertThat(stdinResult.exitCode()).isZero();
        @SuppressWarnings("unchecked")
        var stdinOutput = (Map<String, Object>) codec()
            .readMap(stdinResult.stdout().strip());
        assertThat(stdinOutput).containsEntry("success", true);
        assertThat(marker).doesNotExist();
        assertThat(stateDb).doesNotExist();
    }

    @Test
    void handlesBadInputListActionsAndConflictingFlags()
        throws Exception {
        var marker = tempDir.resolve("executed.marker");
        var stateDb = tempDir.resolve("state.db");
        var manifest = writeManifest(marker);
        var settings = settings(manifest, stateDb, marker);

        var badFile = tempDir.resolve("bad.json");
        Files.writeString(badFile, "{bad");
        var badFileResult = run(
            new String[] {"--validate-only", "--input", badFile.toString()},
            "",
            settings
        );
        assertThat(badFileResult.exitCode()).isEqualTo(2);
        assertThat(
            codec().readMap(badFileResult.stdout().strip())
        ).containsEntry("success", false);

        var missingFile = run(
            new String[] {
                "--validate-only",
                "--input",
                tempDir.resolve("missing.json").toString()
            },
            "",
            settings
        );
        assertThat(missingFile.exitCode()).isEqualTo(2);
        var missingOutput = codec().readMap(missingFile.stdout().strip());
        @SuppressWarnings("unchecked")
        var missingError = (Map<String, Object>) missingOutput.get("error");
        assertThat(missingError)
            .containsEntry("code", "VALIDATION_ERROR")
            .containsEntry("message", "Unable to read input file");

        var badJson = run(
            new String[] {"--validate-only"},
            "{not json",
            settings
        );
        assertThat(badJson.exitCode()).isEqualTo(2);
        @SuppressWarnings("unchecked")
        var badJsonError = (Map<String, Object>) codec()
            .readMap(badJson.stdout().strip())
            .get("error");
        assertThat(badJsonError).containsEntry(
            "code",
            "VALIDATION_ERROR"
        );

        var conflict = run(
            new String[] {"--validate-only", "--list-actions"},
            "",
            settings
        );
        assertThat(conflict.exitCode()).isEqualTo(2);

        var listing = run(
            new String[] {"--list-actions"},
            "",
            settings
        );
        assertThat(listing.exitCode()).isZero();
        var listingOutput = codec().readMap(listing.stdout().strip());
        @SuppressWarnings("unchecked")
        var actions = (List<Map<String, Object>>) listingOutput.get(
            "actions"
        );
        assertThat(actions)
            .extracting(item -> item.get("name"))
            .contains("service.restart", "notify.send", "test.echo");
    }

    @Test
    void executesStdinThroughWrapperAndPreservesExitCodes()
        throws Exception {
        var marker = tempDir.resolve("executed.marker");
        var stateDb = tempDir.resolve("state.db");
        var manifest = writeManifest(marker);
        var settings = settings(manifest, stateDb, marker);
        var body = codec().write(
            payload(
                "test.echo",
                "local",
                Map.of("message", "hello")
            )
        );
        var result = run(new String[] {}, body, settings);
        assertThat(result.exitCode()).isZero();
        var output = codec().readMap(result.stdout().strip());
        assertThat(output)
            .containsEntry("success", true)
            .containsEntry("action", "test.echo");
        @SuppressWarnings("unchecked")
        var execution = (Map<String, Object>) output.get("result");
        assertThat(execution)
            .containsEntry("script", "echo.sh")
            .containsEntry("exit_code", 0);
        assertThat(Files.readAllLines(marker)).containsExactly("ran");
        assertThat(stateDb).exists();

        var duplicate = run(new String[] {}, body, settings);
        assertThat(duplicate.exitCode()).isZero();
        @SuppressWarnings("unchecked")
        var duplicateResult = (Map<String, Object>) codec()
            .readMap(duplicate.stdout().strip())
            .get("result");
        assertThat(duplicateResult).containsEntry("duplicate", true);
        assertThat(Files.readAllLines(marker)).containsExactly("ran");
    }
}
