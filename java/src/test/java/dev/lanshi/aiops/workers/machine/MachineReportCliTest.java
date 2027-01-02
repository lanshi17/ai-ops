package dev.lanshi.aiops.workers.machine;

import static org.assertj.core.api.Assertions.assertThat;

import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.json.JsonMapper;

class MachineReportCliTest {

    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );

    @TempDir
    Path tempDir;

    private record Workspace(
        Path scripts,
        Path manifest,
        Path unitDir,
        Path cronDir
    ) {}

    private static String sha256(Path path) throws Exception {
        return HexFormat.of().formatHex(
            MessageDigest.getInstance("SHA-256")
                .digest(Files.readAllBytes(path))
        );
    }

    private Workspace workspace(String name, String digest)
        throws Exception {
        var root = tempDir.resolve(name);
        var scripts = root.resolve("scripts");
        Files.createDirectories(scripts);
        var managed = scripts.resolve("managed.sh");
        Files.writeString(
            managed,
            "#!/usr/bin/env bash\nprintf 'managed\\n'\n"
        );
        var actualDigest = digest == null ? sha256(managed) : digest;
        var manifest = root.resolve("manifest.yaml");
        Files.writeString(
            manifest,
            """
            schema_version: 1
            scripts:
              - action: test.read
                script: "%s"
                sha256: "%s"
                reference: scripts/managed.sh
                source: test
                category: test
                risk_level: low
                requires_human: false
                auto_execute: false
                read_only: true
                deduplicate: false
                schema:
                  type: object
                  properties: {}
                  required: []
                  additionalProperties: false
                argv: []
            """.formatted(managed, actualDigest)
        );
        var unitDir = root.resolve("systemd");
        Files.createDirectories(unitDir);
        Files.writeString(
            unitDir.resolve("managed.service"),
            "[Service]\nExecStart=/bin/bash " + managed + "\n"
        );
        var cronDir = root.resolve("cron.d");
        Files.createDirectories(cronDir);
        return new Workspace(scripts, manifest, unitDir, cronDir);
    }

    private record CliResult(int code, String stdout) {}

    private static CliResult runReal(
        String[] args,
        Map<String, String> env
    ) {
        var output = new ByteArrayOutputStream();
        var code = MachineReportCli.run(
            args,
            env,
            new PrintStream(output, true, StandardCharsets.UTF_8),
            new PrintStream(new ByteArrayOutputStream())
        );
        return new CliResult(
            code,
            output.toString(StandardCharsets.UTF_8)
        );
    }

    private static String[] baseArgs(Workspace workspace, String name) {
        return new String[] {
            "--machine-id",
            "test-host",
            "--manifest",
            workspace.manifest().toString(),
            "--root",
            workspace.scripts().toString(),
            "--unit-dir",
            workspace.unitDir().toString(),
            "--cron-dir",
            workspace.cronDir().toString()
        };
    }

    @Test
    void buildsReportAndWritesOutputFileWithoutUpload()
        throws Exception {
        var workspace = workspace("build", null);
        var outputFile = tempDir.resolve("out/report.json");
        var args = new ArrayList<>(
            List.of(baseArgs(workspace, "build"))
        );
        args.addAll(List.of("--output", outputFile.toString()));
        var result = runReal(
            args.toArray(String[]::new),
            Map.of()
        );
        assertThat(result.code()).isZero();
        var report = CODEC.readMap(result.stdout());
        assertThat(report)
            .containsEntry("ok", true)
            .containsEntry("machine_id", "test-host")
            .containsEntry("inventory_ok", true)
            .containsEntry("runtime_ok", true);
        assertThat(CODEC.readMap(
            Files.readString(outputFile, StandardCharsets.UTF_8)
        )).isEqualTo(report);
    }

    @Test
    void validatesRequiredUsageAndTokenRules() {
        var missingId = runReal(new String[] {}, Map.of());
        assertThat(missingId.code()).isEqualTo(2);
        assertThat(
            String.valueOf(
                CODEC.readMap(missingId.stdout()).get("error")
            )
        ).contains("machine-id");
        var badId = runReal(
            new String[] {"--machine-id", "Bad ID"},
            Map.of()
        );
        assertThat(badId.code()).isEqualTo(2);
        assertThat(
            String.valueOf(CODEC.readMap(badId.stdout()).get("error"))
        ).contains("machine_id");
        var badDepth = runReal(
            new String[] {
                "--machine-id",
                "test-host",
                "--max-depth",
                "-1"
            },
            Map.of()
        );
        assertThat(badDepth.code()).isEqualTo(2);
        assertThat(
            String.valueOf(
                CODEC.readMap(badDepth.stdout()).get("error")
            )
        ).contains("max-depth");
        var badTimeout = runReal(
            new String[] {
                "--machine-id",
                "test-host",
                "--request-timeout",
                "0"
            },
            Map.of()
        );
        assertThat(badTimeout.code()).isEqualTo(2);
        assertThat(
            String.valueOf(
                CODEC.readMap(badTimeout.stdout()).get("error")
            )
        ).contains("timeout");
        var missingToken = runReal(
            new String[] {
                "--machine-id",
                "test-host",
                "--upload",
                "--api-token-env",
                "TEST_AIOPS_TOKEN"
            },
            Map.of()
        );
        assertThat(missingToken.code()).isEqualTo(2);
        assertThat(
            String.valueOf(
                CODEC.readMap(missingToken.stdout()).get("error")
            )
        ).contains("TEST_AIOPS_TOKEN");
        var noUpload = runReal(
            new String[] {
                "--machine-id",
                "test-host",
                "--emit-incidents"
            },
            Map.of("TEST_AIOPS_TOKEN", "synthetic-secret-value")
        );
        assertThat(noUpload.code()).isEqualTo(2);
        assertThat(
            String.valueOf(
                CODEC.readMap(noUpload.stdout()).get("error")
            )
        ).contains("requires --upload");
    }

    @Test
    void uploadsReportAndEmitsAuditIncidentsWithErrorPaths()
        throws Exception {
        var workspace = workspace("upload", null);
        var env = Map.of(
            "TEST_AIOPS_TOKEN",
            "synthetic-secret-value"
        );
        var calls = new ArrayList<Map<String, Object>>();
        var uploader = new MachineAgent.ReportUploader() {
            @Override
            public Map<String, Object> upload(
                Map<String, Object> report,
                String apiUrl,
                String token,
                double timeout
            ) {
                var call = new LinkedHashMap<String, Object>();
                call.put("kind", "upload");
                call.put("report", report);
                call.put("api_url", apiUrl);
                call.put("token", token);
                call.put("timeout", timeout);
                calls.add(call);
                var response = new LinkedHashMap<String, Object>();
                response.put(
                    "inventory_summary",
                    Map.of("ok", true, "runtime_ok", true)
                );
                response.put(
                    "latest_inventory",
                    Map.of("ok", true, "runtime_ok", true)
                );
                response.put("snapshot_id", 7);
                response.put(
                    "inventory_changes",
                    Map.of(
                        "available",
                        true,
                        "first_report",
                        false,
                        "changed",
                        false,
                        "summary",
                        Map.of("changed", false)
                    )
                );
                return response;
            }
        };
        var emitter = new MachineAgent.IncidentEmitter() {
            @Override
            public Map<String, Object> emit(
                List<Map<String, Object>> incidents,
                String apiUrl,
                String token,
                double timeout
            ) {
                calls.add(Map.of("kind", "emit"));
                return Map.of(
                    "total",
                    incidents.size(),
                    "created",
                    incidents.size(),
                    "deduplicated",
                    0
                );
            }
        };
        var args = new ArrayList<>(
            List.of(baseArgs(workspace, "upload"))
        );
        args.addAll(
            List.of(
                "--upload",
                "--api-url",
                "http://api.test",
                "--api-token-env",
                "TEST_AIOPS_TOKEN"
            )
        );
        var output = new ByteArrayOutputStream();
        var code = MachineReportCli.run(
            args.toArray(String[]::new),
            env,
            new PrintStream(output, true, StandardCharsets.UTF_8),
            new PrintStream(new ByteArrayOutputStream()),
            new MachineReportBuilder()::build,
            uploader,
            emitter
        );
        assertThat(code).isZero();
        var stdout = output.toString(StandardCharsets.UTF_8);
        assertThat(stdout).doesNotContain("synthetic-secret-value");
        var result = CODEC.readMap(stdout);
        assertThat(result)
            .containsEntry("uploaded", true)
            .containsEntry("ok", true)
            .containsEntry("machine_id", "test-host");
        @SuppressWarnings("unchecked")
        var upload = (Map<String, Object>) result.get("upload");
        assertThat(upload)
            .containsEntry("snapshot_id", 7)
            .containsEntry(
                "inventory_changes",
                Map.of(
                    "available",
                    true,
                    "first_report",
                    false,
                    "changed",
                    false,
                    "summary",
                    Map.of("changed", false)
                )
            );
        assertThat(calls.getFirst())
            .containsEntry("kind", "upload")
            .containsEntry("api_url", "http://api.test")
            .containsEntry("token", "synthetic-secret-value")
            .containsEntry("timeout", 15.0);

        var hidden = workspace.scripts().resolve("unmanaged.sh");
        Files.writeString(hidden, "#!/usr/bin/env bash\nexit 0\n");
        Files.writeString(
            workspace.unitDir().resolve("hidden.service"),
            "[Service]\nExecStart=/bin/bash " + hidden + "\n"
        );
        var emitCalls = new ArrayList<Map<String, Object>>();
        var emitUploader = new MachineAgent.ReportUploader() {
            @Override
            public Map<String, Object> upload(
                Map<String, Object> report,
                String apiUrl,
                String token,
                double timeout
            ) {
                return Map.of("snapshot_id", 8);
            }
        };
        var emitEmitter = new MachineAgent.IncidentEmitter() {
            @Override
            public Map<String, Object> emit(
                List<Map<String, Object>> incidents,
                String apiUrl,
                String token,
                double timeout
            ) {
                emitCalls.add(
                    Map.of(
                        "incidents",
                        incidents,
                        "token",
                        token
                    )
                );
                var items = new ArrayList<Map<String, Object>>();
                for (var incident : incidents) {
                    items.add(
                        Map.of(
                            "incident_id",
                            "INC-2026-EMIT",
                            "fingerprint",
                            incident.get("fingerprint"),
                            "created",
                            true,
                            "deduplicated",
                            false
                        )
                    );
                }
                return Map.of(
                    "total",
                    incidents.size(),
                    "created",
                    incidents.size(),
                    "deduplicated",
                    0,
                    "items",
                    items
                );
            }
        };
        var emitArgs = new ArrayList<>(
            List.of(baseArgs(workspace, "emit"))
        );
        emitArgs.addAll(
            List.of(
                "--upload",
                "--emit-incidents",
                "--api-url",
                "http://api.test",
                "--api-token-env",
                "TEST_AIOPS_TOKEN"
            )
        );
        var emitOutput = new ByteArrayOutputStream();
        var emitCode = MachineReportCli.run(
            emitArgs.toArray(String[]::new),
            env,
            new PrintStream(emitOutput, true, StandardCharsets.UTF_8),
            new PrintStream(new ByteArrayOutputStream()),
            new MachineReportBuilder()::build,
            emitUploader,
            emitEmitter
        );
        assertThat(emitCode)
            .withFailMessage(
                "emit stdout=%s",
                emitOutput.toString(StandardCharsets.UTF_8)
            )
            .isEqualTo(1);
        var emitStdout = emitOutput.toString(StandardCharsets.UTF_8);
        assertThat(emitStdout).doesNotContain("synthetic-secret-value");
        var emitResult = CODEC.readMap(emitStdout);
        assertThat(emitResult)
            .containsEntry("uploaded", true)
            .containsEntry("ok", false);
        @SuppressWarnings("unchecked")
        var emittedIncidents =
            (Map<String, Object>) emitResult.get("incidents");
        assertThat(emittedIncidents).containsEntry("created", 1);
        @SuppressWarnings("unchecked")
        var emittedList =
            (List<Map<String, Object>>) emitCalls.getFirst().get(
                "incidents"
            );
        assertThat(emittedList).hasSize(1);
        @SuppressWarnings("unchecked")
        var alert = (Map<String, Object>) emittedList.getFirst().get(
            "alert"
        );
        assertThat(alert)
            .containsEntry("kind", "runtime_binding_uncovered");
        assertThat(emittedList.getFirst()).containsEntry(
            "severity",
            "medium"
        );

        var errorEmitter = new MachineAgent.IncidentEmitter() {
            @Override
            public Map<String, Object> emit(
                List<Map<String, Object>> incidents,
                String apiUrl,
                String token,
                double timeout
            ) {
                throw new MachineUploadException(
                    "UNAUTHENTICATED",
                    "Missing or invalid API token",
                    401
                );
            }
        };
        var errorOutput = new ByteArrayOutputStream();
        var errorCode = MachineReportCli.run(
            emitArgs.toArray(String[]::new),
            env,
            new PrintStream(errorOutput, true, StandardCharsets.UTF_8),
            new PrintStream(new ByteArrayOutputStream()),
            new MachineReportBuilder()::build,
            emitUploader,
            errorEmitter
        );
        assertThat(errorCode).isEqualTo(1);
        var errorResult = CODEC.readMap(
            errorOutput.toString(StandardCharsets.UTF_8)
        );
        assertThat(errorResult)
            .containsEntry("uploaded", true)
            .containsEntry("incidents_uploaded", false);
        @SuppressWarnings("unchecked")
        var error = (Map<String, Object>) errorResult.get("error");
        assertThat(error)
            .containsEntry("code", "UNAUTHENTICATED")
            .containsEntry("status_code", 401);

        var uploadError = new MachineAgent.ReportUploader() {
            @Override
            public Map<String, Object> upload(
                Map<String, Object> report,
                String apiUrl,
                String token,
                double timeout
            ) {
                throw new MachineUploadException(
                    "UNAUTHENTICATED",
                    "Missing or invalid API token",
                    401
                );
            }
        };
        var uploadErrorOutput = new ByteArrayOutputStream();
        assertThat(
            MachineReportCli.run(
                args.toArray(String[]::new),
                env,
                new PrintStream(
                    uploadErrorOutput,
                    true,
                    StandardCharsets.UTF_8
                ),
                new PrintStream(new ByteArrayOutputStream()),
                new MachineReportBuilder()::build,
                uploadError,
                emitter
            )
        ).isEqualTo(1);
        var uploadErrorResult = CODEC.readMap(
            uploadErrorOutput.toString(StandardCharsets.UTF_8)
        );
        assertThat(uploadErrorResult)
            .containsEntry("uploaded", false)
            .containsEntry("report_ok", false);
        @SuppressWarnings("unchecked")
        var uploadErrorBody =
            (Map<String, Object>) uploadErrorResult.get("error");
        assertThat(uploadErrorBody)
            .containsEntry("code", "UNAUTHENTICATED");
    }
}
