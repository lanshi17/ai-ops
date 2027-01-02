package dev.lanshi.aiops.infrastructure.execution.manifest;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class HostCatalogLoaderTest {

    @TempDir
    Path tempDir;

    private Path write(String name, String content) throws Exception {
        var path = tempDir.resolve(name);
        Files.writeString(path, content);
        return path;
    }

    @Test
    void loadsUnifiedCatalogWithRootsActionsAndIgnoredRules() throws Exception {
        var catalogPath = write(
            "catalog.yaml",
            """
            schema_version: 1
            roots:
              - scripts
            actions:
              - action: test.catalog
                script: scripts/catalog.sh
                reference: scripts/catalog.sh
                schema:
                  type: object
                  properties: {}
                argv: []
            ignored:
              - pattern: "*.bak"
                category: ignored
                reason: backup
              - pattern: "/opt/old-*"
                category: legacy
            """
        );
        var catalog = HostCatalogLoader.load(catalogPath);
        assertThat(catalog.sourcePath()).isEqualTo(
            catalogPath.toAbsolutePath().normalize()
        );
        assertThat(catalog.roots()).containsExactly(
            tempDir.resolve("scripts").toAbsolutePath().normalize()
        );
        assertThat(catalog.actions()).containsOnlyKeys("test.catalog");
        var entry = catalog.actions().get("test.catalog");
        assertThat(entry.scriptPath()).isEqualTo(
            tempDir.resolve("scripts/catalog.sh")
                .toAbsolutePath()
                .normalize()
        );
        assertThat(catalog.ignored()).hasSize(2);
        assertThat(catalog.ignored().getFirst())
            .extracting(
                HostCatalog.IgnoredRule::pattern,
                HostCatalog.IgnoredRule::category,
                HostCatalog.IgnoredRule::reason
            )
            .containsExactly("*.bak", "ignored", "backup");
        assertThat(catalog.ignored().get(1))
            .extracting(
                HostCatalog.IgnoredRule::pattern,
                HostCatalog.IgnoredRule::category,
                HostCatalog.IgnoredRule::reason
            )
            .containsExactly("/opt/old-*", "legacy", "");

        var minimal = HostCatalogLoader.load(
            write("minimal.yaml", "schema_version: 1\n")
        );
        assertThat(minimal.roots()).isEmpty();
        assertThat(minimal.actions()).isEmpty();
        assertThat(minimal.ignored()).isEmpty();
    }

    @Test
    void rejectsInvalidCatalogDocuments() throws Exception {
        assertThatThrownBy(() ->
            HostCatalogLoader.load(tempDir.resolve("missing.yaml"))
        )
            .isInstanceOf(ScriptManifestException.class)
            .hasMessageContaining("unable to read host catalog");

        assertInvalid(
            write("bad-yaml.yaml", "schema_version: [1"),
            "not valid YAML"
        );
        assertInvalid(
            write("root-list.yaml", "- nope\n"),
            "root must be an object"
        );
        assertInvalid(
            write("version.yaml", "schema_version: 2\n"),
            "schema_version must be 1"
        );
        assertInvalid(
            write("unknown.yaml", "schema_version: 1\nextra: true\n"),
            "unknown fields"
        );
        assertInvalid(
            write(
                "both-actions.yaml",
                "schema_version: 1\nactions: []\nscripts: []\n"
            ),
            "must not define both actions and scripts"
        );
        assertInvalid(
            write(
                "both-ignored.yaml",
                "schema_version: 1\nignored: []\nexclude: []\n"
            ),
            "must not define both ignored and exclude"
        );
        assertInvalid(
            write(
                "bad-actions.yaml",
                "schema_version: 1\nactions: {}\n"
            ),
            "scripts must be a list"
        );
        assertInvalid(
            write(
                "bad-ignored.yaml",
                "schema_version: 1\nignored: not-list\n"
            ),
            "exclude must be a list"
        );
        assertInvalid(
            write(
                "bad-ignored-entry.yaml",
                "schema_version: 1\nignored:\n  - pattern: ''\n"
            ),
            "pattern must be a non-empty string"
        );
        assertInvalid(
            write(
                "bad-ignored-category.yaml",
                "schema_version: 1\nignored:\n  - pattern: '*.bak'\n    category: ''\n"
            ),
            "category must be a non-empty string"
        );
        assertInvalid(
            write(
                "bad-ignored-reason.yaml",
                "schema_version: 1\nignored:\n  - pattern: '*.bak'\n    reason: 5\n"
            ),
            "reason must be a string"
        );
        assertInvalid(
            write(
                "bad-roots.yaml",
                "schema_version: 1\nroots: nope\n"
            ),
            "roots must be a list of paths"
        );
    }

    private static void assertInvalid(Path path, String message) {
        assertThatThrownBy(() -> HostCatalogLoader.load(path))
            .isInstanceOf(ScriptManifestException.class)
            .hasMessageContaining(message);
    }
}
