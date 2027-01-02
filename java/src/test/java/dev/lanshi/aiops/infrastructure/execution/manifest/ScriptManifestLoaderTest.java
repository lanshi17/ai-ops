package dev.lanshi.aiops.infrastructure.execution.manifest;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ScriptManifestLoaderTest {

    @TempDir
    Path tempDir;

    private Path write(String name, String content) throws Exception {
        var path = tempDir.resolve(name);
        Files.createDirectories(path.getParent());
        Files.writeString(path, content);
        return path;
    }

    private static void assertManifestError(
        Path manifest,
        String expectedMessage
    ) {
        assertThatThrownBy(() -> ScriptManifestLoader.load(manifest))
            .isInstanceOf(ScriptManifestException.class)
            .hasMessageContaining(expectedMessage);
    }

    @Test
    void expandsValidatesAndDeduplicatesRoots() throws Exception {
        var first = tempDir.resolve("first");
        Files.createDirectories(first);
        var manifest = write(
            "manifest.yaml",
            """
            schema_version: 1
            roots:
              - %s
              - %s
              - relative-scripts
            scripts: []
            """.formatted(first, first)
        );
        assertThat(ScriptManifestLoader.loadRoots(manifest))
            .containsExactly(
                first.toAbsolutePath().normalize(),
                tempDir.resolve("relative-scripts").toAbsolutePath().normalize()
            );

        var emptyRoots = write(
            "empty-roots.yaml",
            "schema_version: 1\nscripts: []\n"
        );
        assertThat(ScriptManifestLoader.loadRoots(emptyRoots)).isEmpty();

        var notList = write(
            "bad-roots.yaml",
            "schema_version: 1\nroots: not-a-list\nscripts: []\n"
        );
        assertThatThrownBy(() -> ScriptManifestLoader.loadRoots(notList))
            .isInstanceOf(ScriptManifestException.class)
            .hasMessageContaining("roots must be a list of paths");

        var emptyEntry = write(
            "empty-entry.yaml",
            "schema_version: 1\nroots:\n  - ''\nscripts: []\n"
        );
        assertThatThrownBy(() -> ScriptManifestLoader.loadRoots(emptyEntry))
            .isInstanceOf(ScriptManifestException.class)
            .hasMessageContaining("roots entries must be non-empty");

        var tooMany = new StringBuilder("schema_version: 1\nroots:\n");
        for (int index = 0; index < 257; index++) {
            tooMany.append("  - /tmp/root-").append(index).append('\n');
        }
        tooMany.append("scripts: []\n");
        var tooManyManifest = write("too-many.yaml", tooMany.toString());
        assertThatThrownBy(() -> ScriptManifestLoader.loadRoots(tooManyManifest))
            .isInstanceOf(ScriptManifestException.class)
            .hasMessageContaining("at most 256");

        assertThat(
            ScriptPathExpander.expandPath(
                "${TEST_MANIFEST_ROOT}/scripts",
                tempDir,
                Map.of("TEST_MANIFEST_ROOT", "/opt/aiops")
            )
        ).isEqualTo(Path.of("/opt/aiops/scripts"));
        assertThat(
            ScriptPathExpander.expandPath(
                "${MISSING_MANIFEST_ROOT:-fallback}/scripts",
                tempDir,
                Map.of()
            )
        ).isEqualTo(
            tempDir.resolve("fallback/scripts").toAbsolutePath().normalize()
        );
        assertThatThrownBy(() ->
            ScriptPathExpander.expandPath(
                "${MISSING_MANIFEST_ROOT}/scripts",
                tempDir,
                Map.of()
            )
        )
            .isInstanceOf(ScriptManifestException.class)
            .hasMessageContaining("unresolved environment variable");
    }

    @Test
    void loadsFullManifestAndNormalizesMetadata() throws Exception {
        var manifest = write(
            "manifest.yaml",
            """
            schema_version: 1
            scripts:
              - action: test.echo
                script: scripts/echo.sh
                sha256: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
                reference: scripts/echo.sh
                source: catalog-test
                category: test
                description: catalog test action
                timeout_seconds: 7
                risk_level: low
                requires_human: false
                auto_execute: true
                read_only: true
                deduplicate: false
                free_text_fields: [message]
                schema:
                  type: object
                  properties:
                    message:
                      type: string
                  required: [message]
                  additionalProperties: false
                argv:
                  - --fixed
                  - param: message
                  - param: verbose
                    flag: --verbose
                  - when: check_only
                    flag: --check-only
                rollback_action: test.rollback
                pre_check_action: test.pre
                post_check_action: test.post
            """
        );
        var loaded = ScriptManifestLoader.load(manifest);
        assertThat(loaded.path()).isEqualTo(
            manifest.toAbsolutePath().normalize()
        );
        assertThat(loaded.scripts()).containsOnlyKeys("test.echo");
        var entry = loaded.scripts().get("test.echo");
        assertThat(entry.scriptPath()).isEqualTo(
            tempDir.resolve("scripts/echo.sh").toAbsolutePath().normalize()
        );
        assertThat(entry.reference()).isEqualTo("scripts/echo.sh");
        assertThat(entry.sha256()).isEqualTo("a".repeat(64));
        assertThat(entry.timeoutSeconds()).isEqualTo(7.0);
        assertThat(entry.riskLevel()).isEqualTo("low");
        assertThat(entry.requiresHuman()).isFalse();
        assertThat(entry.autoExecute()).isTrue();
        assertThat(entry.readOnly()).isTrue();
        assertThat(entry.deduplicate()).isFalse();
        assertThat(entry.freeTextFields()).containsExactly("message");
        assertThat(entry.schema()).containsEntry("type", "object");
        assertThat(entry.argv()).containsExactly(
            new ManifestArgvItem.Literal("--fixed"),
            new ManifestArgvItem.Argument("message", null, null),
            new ManifestArgvItem.Argument("verbose", "--verbose", null),
            new ManifestArgvItem.Argument(null, "--check-only", "check_only")
        );
        assertThat(entry.rollbackAction()).isEqualTo("test.rollback");
        assertThat(entry.preCheckAction()).isEqualTo("test.pre");
        assertThat(entry.postCheckAction()).isEqualTo("test.post");
    }

    @Test
    void rejectsInvalidManifestDocumentsAndEntries() throws Exception {
        assertThatThrownBy(() ->
            ScriptManifestLoader.load(tempDir.resolve("missing.yaml"))
        )
            .isInstanceOf(ScriptManifestException.class)
            .hasMessageContaining("unable to read script manifest");

        var badYaml = write("bad.yaml", "schema_version: [1");
        assertManifestError(badYaml, "not valid YAML");

        var rootList = write("root-list.yaml", "- not-an-object\n");
        assertManifestError(rootList, "root must be an object");

        var schemaVersion = write(
            "schema-version.yaml",
            "schema_version: 2\nscripts: []\n"
        );
        assertManifestError(schemaVersion, "schema_version must be 1");

        var scriptsNotList = write(
            "scripts.yaml",
            "schema_version: 1\nscripts: {}\n"
        );
        assertManifestError(scriptsNotList, "scripts must be a list");

        var invalidCases = Map.ofEntries(
            Map.entry(
                "entry",
                """
                schema_version: 1
                scripts:
                  - not-an-object
                """
            ),
            Map.entry(
                "duplicate",
                """
                schema_version: 1
                scripts:
                  - action: test.echo
                    script: a.sh
                  - action: test.echo
                    script: b.sh
                """
            ),
            Map.entry(
                "bad-action",
                """
                schema_version: 1
                scripts:
                  - action: Bad Action
                    script: a.sh
                """
            ),
            Map.entry(
                "bad-sha",
                """
                schema_version: 1
                scripts:
                  - action: test.echo
                    script: a.sh
                    sha256: not-a-digest
                """
            ),
            Map.entry(
                "bad-timeout",
                """
                schema_version: 1
                scripts:
                  - action: test.echo
                    script: a.sh
                    timeout_seconds: 0
                """
            ),
            Map.entry(
                "bad-risk",
                """
                schema_version: 1
                scripts:
                  - action: test.echo
                    script: a.sh
                    risk_level: severe
                """
            ),
            Map.entry(
                "bad-bool",
                """
                schema_version: 1
                scripts:
                  - action: test.echo
                    script: a.sh
                    requires_human: "yes"
                """
            ),
            Map.entry(
                "bad-free-text",
                """
                schema_version: 1
                scripts:
                  - action: test.echo
                    script: a.sh
                    free_text_fields: [""]
                """
            ),
            Map.entry(
                "bad-schema",
                """
                schema_version: 1
                scripts:
                  - action: test.echo
                    script: a.sh
                    schema: []
                """
            ),
            Map.entry(
                "bad-argv-type",
                """
                schema_version: 1
                scripts:
                  - action: test.echo
                    script: a.sh
                    argv: 42
                """
            ),
            Map.entry(
                "bad-argv-item",
                """
                schema_version: 1
                scripts:
                  - action: test.echo
                    script: a.sh
                    argv: [42]
                """
            ),
            Map.entry(
                "bad-argv-keys",
                """
                schema_version: 1
                scripts:
                  - action: test.echo
                    script: a.sh
                    argv:
                      - param: message
                        shell: true
                """
            ),
            Map.entry(
                "bad-argv-combine",
                """
                schema_version: 1
                scripts:
                  - action: test.echo
                    script: a.sh
                    argv:
                      - when: check
                        param: message
                        flag: --check
                """
            ),
            Map.entry(
                "bad-argv-empty",
                """
                schema_version: 1
                scripts:
                  - action: test.echo
                    script: a.sh
                    argv:
                      - flag: --only-flag
                """
            ),
            Map.entry(
                "bad-argv-when-flag",
                """
                schema_version: 1
                scripts:
                  - action: test.echo
                    script: a.sh
                    argv:
                      - when: check
                """
            ),
            Map.entry(
                "bad-companion",
                """
                schema_version: 1
                scripts:
                  - action: test.echo
                    script: a.sh
                    rollback_action: Bad Action
                """
            )
        );
        for (var entry : invalidCases.entrySet()) {
            var path = write(
                "invalid-" + entry.getKey() + ".yaml",
                entry.getValue()
            );
            assertThatThrownBy(() -> ScriptManifestLoader.load(path))
                .as(entry.getKey())
                .isInstanceOf(ScriptManifestException.class);
        }
    }
}
