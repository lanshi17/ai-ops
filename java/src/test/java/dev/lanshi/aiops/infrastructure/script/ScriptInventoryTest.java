package dev.lanshi.aiops.infrastructure.script;

import static org.assertj.core.api.Assertions.assertThat;

import dev.lanshi.aiops.infrastructure.execution.manifest.FileHashes;
import dev.lanshi.aiops.infrastructure.execution.manifest.HostCatalogLoader;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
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

class ScriptInventoryTest {

    @TempDir
    Path tempDir;

    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );

    private Path write(String relative, String content) throws Exception {
        var path = tempDir.resolve(relative);
        Files.createDirectories(path.getParent());
        Files.writeString(path, content);
        return path;
    }

    private static String manifest(String scripts) {
        return "schema_version: 1\nscripts:\n" + scripts;
    }

    @Test
    void verifiesManifestDriftMissingDuplicatesAndExclusions()
        throws Exception {
        var rootA = tempDir.resolve("root-a");
        var rootB = tempDir.resolve("root-b");
        Files.createDirectories(rootA.resolve(".git"));
        Files.createDirectories(rootA.resolve("tests"));
        Files.createDirectories(rootA.resolve("sub"));
        Files.createDirectories(rootB);
        var managedContent = "#!/usr/bin/env bash\necho ok\n";
        var managed = rootA.resolve("ops.sh");
        Files.writeString(managed, managedContent);
        var duplicate = rootB.resolve("copy.sh");
        Files.writeString(duplicate, managedContent);
        Files.writeString(
            rootA.resolve("sub/unique.py"),
            "print('unique')\n"
        );
        Files.writeString(
            rootA.resolve(".git/hidden.sh"),
            "#!/bin/bash\nexit 0\n"
        );
        Files.writeString(
            rootA.resolve("tests/test.sh"),
            "#!/bin/bash\nexit 0\n"
        );
        var deep = rootA.resolve("sub/deep/deeper/too_deep.sh");
        Files.createDirectories(deep.getParent());
        Files.writeString(deep, "#!/bin/bash\nexit 0\n");
        var manifestPath = write(
            "manifest.yaml",
            manifest(
                """
                  - action: notify.send
                    script: %s
                    sha256: %s
                    reference: root-a/ops.sh
                    source: test
                """.formatted(
                    managed,
                    FileHashes.sha256(managed)
                )
            )
        );
        var scanner = new ScriptInventoryScanner();
        var inventory = scanner.build(
            new ScriptInventoryOptions(
                List.of(rootA, rootB),
                manifestPath,
                null,
                null,
                "host-1",
                2
            )
        );
        assertThat(inventory)
            .containsEntry("ok", true)
            .containsEntry("machine_id", "host-1")
            .containsEntry("policy_rule_count", 0);
        assertThat(inventory.get("manifest")).isEqualTo(
            manifestPath.toAbsolutePath().normalize().toString()
        );
        assertThat(inventory.get("roots")).isEqualTo(
            List.of(
                rootA.toAbsolutePath().normalize().toString(),
                rootB.toAbsolutePath().normalize().toString()
            )
        );
        @SuppressWarnings("unchecked")
        var counts = (Map<String, Object>) inventory.get("counts");
        assertThat(counts)
            .containsEntry("scanned", 3)
            .containsEntry("managed", 1)
            .containsEntry("duplicate", 1)
            .containsEntry("unmanaged", 1)
            .containsEntry("duplicate_groups", 1)
            .containsEntry("manifest_ok", 1);
        @SuppressWarnings("unchecked")
        var manifestScripts = (List<Map<String, Object>>) inventory.get(
            "manifest_scripts"
        );
        assertThat(manifestScripts.getFirst())
            .containsEntry("status", "ok");
        @SuppressWarnings("unchecked")
        var duplicateGroups = (List<Map<String, Object>>) inventory.get(
            "duplicate_groups"
        );
        assertThat(duplicateGroups.getFirst().get("paths")).isEqualTo(
            List.of(
                duplicate.toRealPath().toString(),
                managed.toRealPath().toString()
            ).stream().sorted().toList()
        );
        @SuppressWarnings("unchecked")
        var scripts = (List<Map<String, Object>>) inventory.get(
            "scripts"
        );
        var scannedPaths = scripts.stream()
            .map(item -> String.valueOf(item.get("path")))
            .toList();
        assertThat(scannedPaths)
            .doesNotContain(deep.toRealPath().toString())
            .doesNotContain(
                rootA.resolve(".git/hidden.sh").toRealPath().toString()
            )
            .doesNotContain(
                rootA.resolve("tests/test.sh").toRealPath().toString()
            );

        Files.writeString(
            managed,
            "#!/usr/bin/env bash\necho drifted\n"
        );
        var drift = scanner.build(
            new ScriptInventoryOptions(
                List.of(rootA, rootB),
                manifestPath,
                null,
                null,
                "host-1",
                2
            )
        );
        assertThat(drift).containsEntry("ok", false);
        @SuppressWarnings("unchecked")
        var driftCounts = (Map<String, Object>) drift.get("counts");
        assertThat(driftCounts).containsEntry("manifest_drift", 1);
        @SuppressWarnings("unchecked")
        var driftScripts = (List<Map<String, Object>>) drift.get(
            "scripts"
        );
        var managedResolved = managed.toRealPath().toString();
        assertThat(
            driftScripts.stream()
                .filter(item ->
                    managedResolved.equals(item.get("path"))
                )
                .findFirst()
                .orElseThrow()
        ).containsEntry("status", "managed_drift");
        Files.delete(managed);
        var missing = scanner.build(
            new ScriptInventoryOptions(
                List.of(rootA, rootB),
                manifestPath,
                null,
                null,
                "host-1",
                2
            )
        );
        assertThat(missing).containsEntry("ok", false);
        @SuppressWarnings("unchecked")
        var missingCounts = (Map<String, Object>) missing.get("counts");
        assertThat(missingCounts).containsEntry("manifest_missing", 1);
    }

    @Test
    void policyDispositionsOverrideDuplicatesAndClassifyUnreadable()
        throws Exception {
        var root = tempDir.resolve("policy-root");
        var managed = write(
            "policy-root/ops.sh",
            "#!/usr/bin/env bash\necho managed\n"
        );
        var noise = write(
            "policy-root/noise.sh",
            "#!/usr/bin/env bash\necho noise\n"
        );
        write("policy-root/remaining.py", "print('unclassified')\n");
        var manifestPath = write(
            "manifest-policy.yaml",
            manifest(
                """
                  - action: notify.send
                    script: %s
                    sha256: %s
                    reference: root/ops.sh
                """.formatted(
                    managed,
                    FileHashes.sha256(managed)
                )
            )
        );
        var policyPath = write(
            "policy.yaml",
            """
            schema_version: 1
            exclude:
              - pattern: "%s"
                category: third_party_tools
                reason: vendor wrapper
            """.formatted(noise)
        );
        var scanner = new ScriptInventoryScanner();
        var inventory = scanner.build(
            new ScriptInventoryOptions(
                List.of(root),
                manifestPath,
                policyPath,
                null,
                null,
                3
            )
        );
        assertThat(inventory)
            .containsEntry("ok", true)
            .containsEntry("policy_rule_count", 1);
        assertThat(inventory.get("policy")).isEqualTo(
            policyPath.toAbsolutePath().normalize().toString()
        );
        @SuppressWarnings("unchecked")
        var counts = (Map<String, Object>) inventory.get("counts");
        assertThat(counts)
            .containsEntry("scanned", 3)
            .containsEntry("managed", 1)
            .containsEntry("ignored", 1)
            .containsEntry("unmanaged", 1);
        assertThat(inventory.get("policy_categories")).isEqualTo(
            Map.of("third_party_tools", 1)
        );
        @SuppressWarnings("unchecked")
        var scripts = (List<Map<String, Object>>) inventory.get(
            "scripts"
        );
        var noiseResolved = noise.toRealPath().toString();
        assertThat(
            scripts.stream()
                .filter(item ->
                    noiseResolved.equals(item.get("path"))
                )
                .findFirst()
                .orElseThrow()
        )
            .containsEntry("status", "ignored")
            .containsEntry("policy_category", "third_party_tools")
            .containsEntry("policy_reason", "vendor wrapper");

        var duplicateRoot = tempDir.resolve("dup-root");
        var secretOriginal = write(
            "dup-root/secret-original.py",
            "print('same secret')\n"
        );
        var secretCopy = write(
            "dup-root/secret-copy.py",
            "print('same secret')\n"
        );
        var benignA = write(
            "dup-root/benign-a.sh",
            "#!/usr/bin/env bash\necho benign\n"
        );
        var benignB = write(
            "dup-root/benign-b.sh",
            "#!/usr/bin/env bash\necho benign\n"
        );
        var duplicatePolicy = write(
            "duplicate-policy.yaml",
            """
            schema_version: 1
            exclude:
              - pattern: "%s"
                category: security_blocked
                reason: hardcoded credential
              - pattern: "%s"
                category: dev_tooling
                reason: reviewed helper
            """.formatted(secretCopy, benignB)
        );
        var duplicateInventory = scanner.build(
            new ScriptInventoryOptions(
                List.of(duplicateRoot),
                null,
                duplicatePolicy,
                null,
                null,
                3
            )
        );
        @SuppressWarnings("unchecked")
        var duplicateScripts = (List<Map<String, Object>>)
            duplicateInventory.get("scripts");
        var byPath = new LinkedHashMap<String, Map<String, Object>>();
        for (var item : duplicateScripts) {
            byPath.put(String.valueOf(item.get("path")), item);
        }
        assertThat(
            byPath.get(secretCopy.toRealPath().toString())
        )
            .containsEntry("status", "ignored")
            .containsEntry("policy_category", "security_blocked");
        assertThat(
            byPath.get(secretOriginal.toRealPath().toString())
        ).containsEntry("status", "duplicate");
        assertThat(byPath.get(benignA.toRealPath().toString()))
            .containsEntry("status", "duplicate");
        assertThat(byPath.get(benignB.toRealPath().toString()))
            .containsEntry("status", "ignored")
            .containsEntry("policy_category", "dev_tooling");
        @SuppressWarnings("unchecked")
        var duplicateCounts = (Map<String, Object>)
            duplicateInventory.get("counts");
        assertThat(duplicateCounts)
            .containsEntry("ignored", 2)
            .containsEntry("duplicate", 2);
        assertThat(duplicateInventory.get("policy_categories"))
            .isEqualTo(
                Map.of(
                    "dev_tooling",
                    1,
                    "security_blocked",
                    1
                )
            );

        var unreadableRoot = tempDir.resolve("unreadable-root");
        var protectedScript = write(
            "unreadable-root/protected.py",
            "print('secret')\n"
        );
        write(
            "unreadable-root/readable.sh",
            "#!/usr/bin/env bash\nexit 0\n"
        );
        var unreadablePolicy = write(
            "unreadable-policy.yaml",
            """
            schema_version: 1
            exclude:
              - pattern: "%s"
                category: root_owned_dependency
                reason: unreadable
            """.formatted(protectedScript)
        );
        var injectedScanner = new ScriptInventoryScanner(path -> {
            if ("protected.py".equals(path.getFileName().toString())) {
                throw new IOException("permission denied");
            }
            return FileHashes.sha256(path);
        });
        var unreadableInventory = injectedScanner.build(
            new ScriptInventoryOptions(
                List.of(unreadableRoot),
                null,
                unreadablePolicy,
                null,
                null,
                3
            )
        );
        @SuppressWarnings("unchecked")
        var unreadableCounts = (Map<String, Object>)
            unreadableInventory.get("counts");
        assertThat(unreadableCounts)
            .containsEntry("unreadable", 1)
            .containsEntry("managed", 0);
        assertThat(
            unreadableInventory.get("unreadable_policy_categories")
        ).isEqualTo(Map.of("root_owned_dependency", 1));
        @SuppressWarnings("unchecked")
        var unreadableItems = (List<Map<String, Object>>)
            unreadableInventory.get("unreadable");
        assertThat(unreadableItems).singleElement()
            .satisfies(item -> {
                assertThat(item)
                    .containsEntry(
                        "path",
                        protectedScript.toRealPath().toString()
                    )
                    .containsEntry("error", "IOException")
                    .containsEntry(
                        "policy_category",
                        "root_owned_dependency"
                    )
                    .containsEntry("policy_reason", "unreadable");
            });
    }

    @Test
    void buildsInventoryFromUnifiedHostCatalog() throws Exception {
        var root = tempDir.resolve("bin");
        var managed = write(
            "bin/managed.sh",
            "#!/usr/bin/env bash\necho managed\n"
        );
        var ignored = write(
            "bin/ignored.sh",
            "#!/usr/bin/env bash\necho ignored\n"
        );
        write(
            "bin/other.sh",
            "#!/usr/bin/env bash\necho other\n"
        );
        var catalogPath = write(
            "catalog.yaml",
            """
            schema_version: 1
            roots:
              - %s
            actions:
              - action: test.check
                script: %s
                sha256: %s
                reference: bin/managed.sh
                source: test
                category: test
                risk_level: low
                requires_human: false
                auto_execute: true
                read_only: true
                deduplicate: false
                timeout_seconds: 10
                schema:
                  type: object
                  properties: {}
                  required: []
                  additionalProperties: false
                argv: []
            ignored:
              - pattern: "%s"
                category: out_of_scope
                reason: test ignored script
            """.formatted(
                root,
                managed,
                FileHashes.sha256(managed),
                ignored
            )
        );
        var catalog = HostCatalogLoader.load(catalogPath);
        var inventory = new ScriptInventoryScanner().build(
            new ScriptInventoryOptions(
                catalog.roots(),
                null,
                null,
                catalogPath,
                "test-host",
                3
            )
        );
        @SuppressWarnings("unchecked")
        var scripts = (List<Map<String, Object>>) inventory.get(
            "scripts"
        );
        var statuses = new LinkedHashMap<String, Object>();
        for (var item : scripts) {
            statuses.put(
                String.valueOf(item.get("path")),
                item.get("status")
            );
        }
        assertThat(statuses)
            .containsEntry(managed.toRealPath().toString(), "managed")
            .containsEntry(
                ignored.toRealPath().toString(),
                "ignored"
            )
            .containsEntry(
                root.resolve("other.sh").toRealPath().toString(),
                "unmanaged"
            );
        assertThat(inventory)
            .containsEntry("ok", true)
            .containsEntry("policy_rule_count", 1)
            .containsEntry(
                "manifest",
                catalogPath.toAbsolutePath().normalize().toString()
            );
        @SuppressWarnings("unchecked")
        var manifestScripts = (List<Map<String, Object>>) inventory.get(
            "manifest_scripts"
        );
        assertThat(manifestScripts.getFirst())
            .containsEntry("status", "ok");
    }

    @Test
    void cliOutputsJsonHandlesDriftMissingRootsAndInvalidPolicy()
        throws Exception {
        var rootA = tempDir.resolve("cli-root-a");
        var managed = write(
            "cli-root-a/ops.sh",
            "#!/usr/bin/env bash\necho ok\n"
        );
        var manifestPath = write(
            "cli-manifest.yaml",
            """
            schema_version: 1
            roots:
              - %s
            scripts:
              - action: notify.send
                script: %s
                sha256: %s
                reference: root-a/ops.sh
            """.formatted(
                rootA,
                managed,
                FileHashes.sha256(managed)
            )
        );
        var outputFile = tempDir.resolve("inventory.json");
        var result = runCli(
            new String[] {
                "--manifest",
                manifestPath.toString(),
                "--root",
                rootA.toString(),
                "--max-depth",
                "2",
                "--output",
                outputFile.toString()
            },
            Map.of()
        );
        assertThat(result.exitCode()).isZero();
        var inventory = CODEC.readMap(result.stdout().strip());
        assertThat(inventory).containsEntry("ok", true);
        @SuppressWarnings("unchecked")
        var counts = (Map<String, Object>) inventory.get("counts");
        assertThat(counts).containsEntry("scanned", 1);
        assertThat(
            CODEC.readMap(Files.readString(outputFile))
        ).isEqualTo(inventory);

        var rootFallback = runCli(
            new String[] {"--manifest", manifestPath.toString()},
            Map.of()
        );
        assertThat(rootFallback.exitCode()).isZero();
        assertThat(
            ((List<?>) CODEC.readMap(
                rootFallback.stdout().strip()
            ).get("roots")).getFirst()
        ).isEqualTo(rootA.toAbsolutePath().normalize().toString());

        Files.writeString(
            managed,
            "#!/usr/bin/env bash\necho drift\n"
        );
        var drift = runCli(
            new String[] {
                "--manifest",
                manifestPath.toString(),
                "--root",
                rootA.toString()
            },
            Map.of()
        );
        assertThat(drift.exitCode()).isEqualTo(1);
        @SuppressWarnings("unchecked")
        var driftCounts = (Map<String, Object>) CODEC.readMap(
            drift.stdout().strip()
        ).get("counts");
        assertThat(driftCounts).containsEntry("manifest_drift", 1);

        var noRoots = runCli(new String[] {}, Map.of());
        assertThat(noRoots.exitCode()).isEqualTo(2);
        assertThat(noRoots.stderr()).contains("at least one --root");

        var missingRoot = runCli(
            new String[] {
                "--manifest",
                manifestPath.toString(),
                "--root",
                tempDir.resolve("missing-root").toString()
            },
            Map.of()
        );
        assertThat(missingRoot.exitCode()).isEqualTo(2);
        var missingBody = CODEC.readMap(
            missingRoot.stdout().strip()
        );
        assertThat(missingBody).containsEntry("ok", false);
        assertThat(String.valueOf(missingBody.get("error")))
            .contains("does not exist");

        var invalidPolicy = write(
            "bad-policy.yaml",
            "schema_version: 2\nexclude: []\n"
        );
        var badPolicy = runCli(
            new String[] {
                "--manifest",
                manifestPath.toString(),
                "--policy",
                invalidPolicy.toString(),
                "--root",
                rootA.toString()
            },
            Map.of()
        );
        assertThat(badPolicy.exitCode()).isEqualTo(2);
        var badPolicyBody = CODEC.readMap(
            badPolicy.stdout().strip()
        );
        assertThat(badPolicyBody).containsEntry("ok", false);
        assertThat(String.valueOf(badPolicyBody.get("error")))
            .contains("schema_version must be 1");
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
        int code = ScriptInventoryCli.run(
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
