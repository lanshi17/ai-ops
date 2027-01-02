package dev.lanshi.aiops.infrastructure.script;

import static org.assertj.core.api.Assertions.assertThat;

import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.json.JsonMapper;

class RuntimeBindingTest {

    @TempDir
    Path tempDir;

    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );

    @Test
    void detectsUncoveredReferencesAndClassifiesSymlinksAndBinaries()
        throws Exception {
        var scriptsDir = tempDir.resolve("scripts");
        Files.createDirectories(scriptsDir);
        var managed = scriptsDir.resolve("managed.sh");
        Files.writeString(
            managed,
            "#!/usr/bin/env bash\nexit 0\n"
        );
        var ignored = scriptsDir.resolve("ignored.py");
        Files.writeString(ignored, "print('ignored')\n");
        var hidden = scriptsDir.resolve("not-scanned.sh");
        Files.writeString(
            hidden,
            "#!/usr/bin/env bash\nexit 0\n"
        );
        var unitDir = tempDir.resolve("systemd");
        Files.createDirectories(unitDir);
        Files.writeString(
            unitDir.resolve("managed.service"),
            "[Service]\nExecStart=/bin/bash " + managed + "\n"
        );
        Files.writeString(
            unitDir.resolve("ignored.service"),
            "[Service]\nExecStart=/usr/bin/python3 " + ignored + "\n"
        );
        Files.writeString(
            unitDir.resolve("hidden.service"),
            "[Service]\nExecStart=/bin/bash " + hidden + "\n"
        );
        var cronDir = tempDir.resolve("cron.d");
        Files.createDirectories(cronDir);
        Files.writeString(
            cronDir.resolve("jobs"),
            "0 5 * * * root /bin/bash " + managed + " --flag\n"
        );
        var externalTool = tempDir.resolve("external-tool");
        Files.writeString(
            externalTool,
            "#!/bin/sh\nexit 0\n"
        );
        externalTool.toFile().setExecutable(true);
        var externalLink = scriptsDir.resolve("external-tool");
        Files.createSymbolicLink(externalLink, externalTool);
        Files.writeString(
            unitDir.resolve("external.service"),
            "[Service]\nExecStart=" + externalLink + "\n"
        );
        var inventory = tempDir.resolve("inventory.json");
        Files.writeString(
            inventory,
            CODEC.write(
                Map.of(
                    "schema_version",
                    1,
                    "scripts",
                    List.of(
                        Map.of(
                            "path",
                            managed.toRealPath().toString(),
                            "status",
                            "managed"
                        ),
                        Map.of(
                            "path",
                            ignored.toRealPath().toString(),
                            "status",
                            "ignored"
                        )
                    )
                )
            )
        );
        var auditor = new RuntimeBindingAuditor();
        var report = auditor.audit(
            inventory,
            List.of(unitDir),
            List.of(cronDir)
        );
        assertThat(report)
            .containsEntry("ok", false)
            .containsEntry("references_count", 5);
        @SuppressWarnings("unchecked")
        var classifications = (Map<String, Object>) report.get(
            "classification_counts"
        );
        assertThat(classifications)
            .containsEntry("managed", 2)
            .containsEntry("policy_ignored", 1)
            .containsEntry("script_not_in_inventory", 1)
            .containsEntry("symlink_other", 1);
        @SuppressWarnings("unchecked")
        var uncovered = (List<Map<String, Object>>) report.get(
            "uncovered_references"
        );
        assertThat(uncovered).hasSize(2);
        var uncoveredPaths = new HashSet<Object>();
        for (var item : uncovered) {
            uncoveredPaths.add(item.get("script_path_candidate"));
        }
        assertThat(uncoveredPaths).contains(
            hidden.toString(),
            externalLink.toString()
        );

        var uvTools = tempDir.resolve(".local/share/uv/tools");
        Files.createDirectories(uvTools);
        var uvTarget = uvTools.resolve("tool-script");
        Files.writeString(uvTarget, "#!/bin/sh\nexit 0\n");
        uvTarget.toFile().setExecutable(true);
        var uvLink = scriptsDir.resolve("uv-tool");
        Files.createSymbolicLink(uvLink, uvTarget);
        Files.writeString(
            unitDir.resolve("uv.service"),
            "[Section]\nExecStart=" + uvLink + "\n"
        );
        Files.delete(unitDir.resolve("hidden.service"));
        Files.delete(unitDir.resolve("external.service"));
        var binary = tempDir.resolve("binary-tool");
        Files.write(binary, new byte[] {0x7f, 'E', 'L', 'F'});
        binary.toFile().setExecutable(true);
        Files.writeString(
            unitDir.resolve("binary.service"),
            "[Service]\nExecStart=" + binary + "\n"
        );
        var binaryLink = scriptsDir.resolve("binary-link");
        Files.createSymbolicLink(binaryLink, binary);
        Files.writeString(
            unitDir.resolve("binary-link.service"),
            "[Service]\nExecStart=" + binaryLink + "\n"
        );
        var second = auditor.audit(
            inventory,
            List.of(unitDir),
            List.of(cronDir)
        );
        assertThat(second).containsEntry("ok", true);
        @SuppressWarnings("unchecked")
        var secondClassifications =
            (Map<String, Object>) second.get("classification_counts");
        assertThat(secondClassifications)
            .containsEntry("symlink_external_tool", 2)
            .containsEntry("binary_or_non_script", 1);
        assertThat(second.get("uncovered_references"))
            .isEqualTo(List.of());

        var cli = runCli(
            new String[] {
                "--inventory",
                inventory.toString(),
                "--unit-dir",
                unitDir.toString(),
                "--cron-dir",
                cronDir.toString()
            },
            Map.of()
        );
        assertThat(cli.exitCode()).isZero();
        assertThat(
            CODEC.readMap(cli.stdout().strip())
        ).containsEntry("ok", true);

        var noArgs = runCli(new String[] {}, Map.of());
        assertThat(noArgs.exitCode()).isEqualTo(2);
        assertThat(noArgs.stderr()).contains("inventory");

        var badInventory = tempDir.resolve("bad.json");
        Files.writeString(badInventory, "{bad");
        var bad = runCli(
            new String[] {"--inventory", badInventory.toString()},
            Map.of()
        );
        assertThat(bad.exitCode()).isEqualTo(2);
        assertThat(
            CODEC.readMap(bad.stdout().strip())
        ).containsEntry("ok", false);
    }

    private record CliResult(
        int exitCode,
        String stdout,
        String stderr
    ) {}

    private static CliResult runCli(
        String[] args,
        Map<String, String> environment
    ) {
        var stdout = new ByteArrayOutputStream();
        var stderr = new ByteArrayOutputStream();
        int code = RuntimeBindingCli.run(
            args,
            new PrintStream(stdout, true, StandardCharsets.UTF_8),
            new PrintStream(stderr, true, StandardCharsets.UTF_8),
            environment
        );
        return new CliResult(
            code,
            stdout.toString(StandardCharsets.UTF_8),
            stderr.toString(StandardCharsets.UTF_8)
        );
    }
}
