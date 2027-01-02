package dev.lanshi.aiops.infrastructure.script;

import static org.assertj.core.api.Assertions.assertThat;

import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.json.JsonMapper;

class SecretScanTest {

    @TempDir
    Path tempDir;

    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );

    private static String syntheticLeakyScript() {
        var knownToken = "sk-" + "x".repeat(24);
        return String.join(
            "\n",
            "export API_TOKEN=\"" + "synthetic-value-" + "1234567890" + "\"",
            "PASSWORD=" + "supersecretvalue123",
            "const client_secret = \"" + "abcdefgh12345678" + "\";",
            "KNOWN = \"" + knownToken + "\"",
            "# SECRET=\"comment-value-123456\"",
            "TOKEN=\"$TOKEN\"",
            "SECRET=\"${SECRET:-}\"",
            "API_KEY=\"REPLACE_WITH_TOKEN\"",
            "PASSWORD=\"example-not-real-value\"",
            "normal = \"not-a-secret\"",
            "TOKEN = os.environ.get('TOKEN')"
        );
    }

    @Test
    void masksValuesAndSkipsSafePatterns() {
        var scanner = new SecretScanner();
        var findings = scanner.scanText(
            syntheticLeakyScript(),
            "/tmp/leaky.sh"
        );
        assertThat(
            findings.stream()
                .map(item ->
                    List.of(
                        item.get("line"),
                        item.get("kind"),
                        item.get("key")
                    )
                )
                .toList()
        ).containsExactly(
            List.of(1, "sensitive_assignment", "api_token"),
            List.of(2, "sensitive_assignment", "password"),
            List.of(3, "sensitive_assignment", "client_secret"),
            List.of(4, "known_token_prefix", "token_prefix")
        );
        assertThat(findings).allSatisfy(item -> {
            assertThat(item).containsEntry("path", "/tmp/leaky.sh");
            assertThat(item).containsEntry("severity", "high");
            assertThat(String.valueOf(item.get("fingerprint")))
                .startsWith("secret-scan-");
            assertThat(item.keySet()).containsExactlyInAnyOrder(
                "path",
                "line",
                "kind",
                "key",
                "severity",
                "fingerprint"
            );
        });
        assertThat(
            findings.stream()
                .map(item -> item.get("fingerprint"))
                .distinct()
                .count()
        ).isEqualTo(4);
        var rendered = CODEC.write(findings);
        for (var secret : List.of(
            "synthetic-value-1234567890",
            "supersecretvalue123",
            "abcdefgh12345678",
            "sk-" + "x".repeat(24),
            "comment-value-123456",
            "example-not-real-value"
        )) {
            assertThat(rendered).doesNotContain(secret);
        }
    }

    @Test
    void scansPathsCliOutputAndNegativeControls() throws Exception {
        var leaky = tempDir.resolve("leaky.sh");
        Files.writeString(leaky, syntheticLeakyScript());
        var clean = tempDir.resolve("clean.sh");
        Files.writeString(
            clean,
            """
            #!/usr/bin/env bash
            export API_TOKEN="$API_TOKEN"
            SECRET="${SECRET:-}"
            # PASSWORD=comment-value-123456
            PLACEHOLDER="REPLACE_WITH_TOKEN"
            payload = b'src="config.js?token=' + SECRET.encode() + b'"'
            """
        );
        var missing = tempDir.resolve("missing.sh");
        var scanner = new SecretScanner();
        var report = scanner.scanPaths(
            List.of(leaky, clean, leaky, missing)
        );
        assertThat(report)
            .containsEntry("ok", false)
            .containsEntry("scanned_files", 2)
            .containsEntry("findings_count", 4);
        assertThat(report.get("counts_by_severity")).isEqualTo(
            Map.of("high", 4)
        );
        assertThat(report.get("counts_by_kind")).isEqualTo(
            Map.of(
                "known_token_prefix",
                1,
                "sensitive_assignment",
                3
            )
        );
        @SuppressWarnings("unchecked")
        var unreadable = (List<Map<String, Object>>) report.get(
            "unreadable"
        );
        assertThat(unreadable).singleElement()
            .satisfies(item -> {
                assertThat(item)
                    .containsEntry("path", missing.toString())
                    .containsEntry("error_type", "FileNotFoundError");
            });
        var rendered = CODEC.write(report);
        assertThat(rendered)
            .doesNotContain("synthetic-value-1234567890")
            .doesNotContain("supersecretvalue123");

        var outputFile = tempDir.resolve("scan.json");
        var cli = runCli(
            new String[] {
                "--root",
                tempDir.toString(),
                "--output",
                outputFile.toString()
            }
        );
        assertThat(cli.exitCode()).isEqualTo(1);
        var stdout = CODEC.readMap(cli.stdout().strip());
        assertThat(stdout.get("findings")).isEqualTo(
            report.get("findings")
        );
        assertThat(stdout.get("counts_by_kind")).isEqualTo(
            report.get("counts_by_kind")
        );
        assertThat(stdout.get("unreadable")).isEqualTo(List.of());
        assertThat(
            CODEC.readMap(Files.readString(outputFile))
        ).isEqualTo(stdout);

        var cleanRoot = tempDir.resolve("clean-root");
        Files.createDirectories(cleanRoot);
        Files.writeString(cleanRoot.resolve("ok.sh"), Files.readString(clean));
        var cleanCli = runCli(
            new String[] {"--root", cleanRoot.toString()}
        );
        assertThat(cleanCli.exitCode()).isZero();
        var cleanReport = CODEC.readMap(
            cleanCli.stdout().strip()
        );
        assertThat(cleanReport)
            .containsEntry("findings_count", 0)
            .containsEntry("ok", true);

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
                            leaky.toString(),
                            "status",
                            "managed"
                        )
                    )
                )
            )
        );
        var inventoryCli = runCli(
            new String[] {"--inventory", inventory.toString()}
        );
        assertThat(inventoryCli.exitCode()).isEqualTo(1);
        assertThat(
            CODEC.readMap(
                inventoryCli.stdout().strip()
            ).get("findings_count")
        ).isEqualTo(4);

        var badInventory = tempDir.resolve("bad-inventory.json");
        Files.writeString(badInventory, "{not-json");
        var badCli = runCli(
            new String[] {"--inventory", badInventory.toString()}
        );
        assertThat(badCli.exitCode()).isEqualTo(2);
        assertThat(
            CODEC.readMap(badCli.stdout().strip())
        ).containsEntry("ok", false);

        var noArgs = runCli(new String[] {});
        assertThat(noArgs.exitCode()).isEqualTo(2);
        assertThat(String.valueOf(
            CODEC.readMap(noArgs.stdout().strip()).get("error")
        )).contains("--inventory or --root");

        var missingRoot = runCli(
            new String[] {
                "--root",
                tempDir.resolve("does-not-exist").toString()
            }
        );
        assertThat(missingRoot.exitCode()).isEqualTo(2);
    }

    private record CliResult(
        int exitCode,
        String stdout
    ) {}

    private static CliResult runCli(String[] args) {
        var stdout = new ByteArrayOutputStream();
        int code = SecretScanCli.run(
            args,
            new PrintStream(stdout, true, StandardCharsets.UTF_8)
        );
        return new CliResult(
            code,
            stdout.toString(StandardCharsets.UTF_8)
        );
    }
}
