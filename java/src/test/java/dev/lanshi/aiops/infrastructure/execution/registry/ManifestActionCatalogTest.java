package dev.lanshi.aiops.infrastructure.execution.registry;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.lanshi.aiops.infrastructure.execution.manifest.ScriptManifestException;
import dev.lanshi.aiops.infrastructure.execution.manifest.ScriptManifestLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ManifestActionCatalogTest {

    @TempDir
    Path tempDir;

    private Path write(String content) throws Exception {
        var path = tempDir.resolve("manifest.yaml");
        Files.writeString(path, content);
        return path;
    }

    private Map<String, ActionDefinition> catalog(String manifest)
        throws Exception {
        return ManifestActionCatalog.build(
            ScriptManifestLoader.load(write(manifest))
        );
    }

    @Test
    void buildsCustomActionMetadataWithOverridesAndDefaults()
        throws Exception {
        var definitions = catalog(
            """
            schema_version: 1
            scripts:
              - action: test.echo
                script: scripts/echo.sh
                sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
                reference: scripts/echo.sh
                description: catalog test action
                risk_level: low
                requires_human: false
                auto_execute: true
                read_only: true
                deduplicate: false
                timeout_seconds: 7
                category: test
                free_text_fields: [message]
                schema:
                  type: object
                  properties:
                    message:
                      type: string
                  additionalProperties: false
                argv:
                  - param: message
              - action: test.defaults
                script: scripts/defaults.sh
                reference: scripts/defaults.sh
                schema:
                  type: object
                  properties: {}
                argv: []
            """
        );
        var custom = definitions.get("test.echo");
        assertThat(custom).isNotNull();
        var metadata = custom.metadata();
        assertThat(metadata)
            .containsEntry("name", "test.echo")
            .containsEntry("description", "catalog test action")
            .containsEntry("timeout_seconds", 7.0)
            .containsEntry("risk_level", "low")
            .containsEntry("requires_human", false)
            .containsEntry("auto_execute", true)
            .containsEntry("read_only", true)
            .containsEntry("deduplicate", false)
            .containsEntry("idempotency_key", null)
            .containsEntry("health_check", false)
            .containsEntry("targets", null)
            .containsEntry("category", "test")
            .containsEntry("source_script", "scripts/echo.sh")
            .doesNotContainKeys("argv", "script_path");
        assertThat(metadata.get("retry_policy")).isEqualTo(
            Map.of(
                "max_attempts", 1,
                "backoff_seconds", 0,
                "decided_by", "stackstorm"
            )
        );
        assertThat(custom.freeTextFields()).containsExactly("message");

        var defaults = definitions.get("test.defaults");
        assertThat(defaults).isNotNull();
        assertThat(defaults.metadata())
            .containsEntry(
                "description",
                "Manifest-managed script scripts/defaults.sh"
            )
            .containsEntry("timeout_seconds", 30.0)
            .containsEntry("risk_level", "medium")
            .containsEntry("requires_human", true)
            .containsEntry("auto_execute", false)
            .containsEntry("read_only", false)
            .containsEntry("deduplicate", true)
            .containsEntry(
                "idempotency_key",
                ActionDefinition.DEFAULT_IDEMPOTENCY_KEY
            )
            .containsEntry("category", "script")
            .containsEntry("source_script", "scripts/defaults.sh");
        assertThat(defaults.freeTextFields()).isEmpty();
    }

    @Test
    void overridesBuiltInScriptActionsAndRejectsInvalidOverrides()
        throws Exception {
        var definitions = catalog(
            """
            schema_version: 1
            scripts:
              - action: notify.send
                script: scripts/notify-custom.sh
                reference: scripts/notify-custom.sh
                sha256: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
                description: custom notify
                timeout_seconds: 12
                risk_level: medium
                category: custom-notify
            """
        );
        var notify = definitions.get("notify.send");
        assertThat(notify).isNotNull();
        assertThat(notify.metadata())
            .containsEntry("description", "custom notify")
            .containsEntry("timeout_seconds", 12.0)
            .containsEntry("risk_level", "medium")
            .containsEntry("requires_human", true)
            .containsEntry("auto_execute", false)
            .containsEntry("read_only", false)
            .containsEntry("deduplicate", true)
            .containsEntry("category", "custom-notify")
            .containsEntry("source_script", "scripts/notify-custom.sh");
        assertThat(notify.schema()).isEqualTo(
            DefaultActionRegistry
                .build()
                .get("notify.send")
                .orElseThrow()
                .schema()
        );
        assertThat(notify.freeTextFields()).containsExactlyInAnyOrder(
            "title",
            "content"
        );

        assertThatThrownBy(() ->
            catalog(
                """
                schema_version: 1
                scripts:
                  - action: deploy.run
                    script: scripts/deploy.sh
                    schema:
                      type: object
                    argv: []
                """
            )
        )
            .isInstanceOf(ScriptManifestException.class)
            .hasMessageContaining(
                "built-in action only accepts script/sha256/metadata overrides"
            );

        assertThatThrownBy(() ->
            catalog(
                """
                schema_version: 1
                scripts:
                  - action: test.custom
                    script: scripts/custom.sh
                    schema:
                      type: object
                """
            )
        )
            .isInstanceOf(ScriptManifestException.class)
            .hasMessageContaining("custom action requires schema and argv");

        assertThatThrownBy(() ->
            catalog(
                """
                schema_version: 1
                scripts:
                  - action: service.restart
                    script: scripts/override.sh
                    schema:
                      type: object
                    argv: []
                """
            )
        )
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("Action already registered: service.restart");
    }

    @Test
    void defaultRegistryMetadataMatchesPythonContract() {
        var registry = DefaultActionRegistry.build();
        var restart = registry.get("service.restart").orElseThrow();
        assertThat(restart.metadata())
            .containsEntry("timeout_seconds", 30.0)
            .containsEntry("risk_level", "medium")
            .containsEntry("requires_human", true)
            .containsEntry("auto_execute", false)
            .containsEntry("read_only", false)
            .containsEntry("deduplicate", true)
            .containsEntry("health_check", true)
            .containsEntry("category", "linux")
            .containsEntry(
                "idempotency_key",
                ActionDefinition.DEFAULT_IDEMPOTENCY_KEY
            );
        assertThat(restart.metadata().get("retry_policy")).isEqualTo(
            Map.of(
                "max_attempts", 1,
                "backoff_seconds", 0,
                "decided_by", "stackstorm"
            )
        );

        var status = registry.get("service.status").orElseThrow();
        assertThat(status.metadata())
            .containsEntry("timeout_seconds", 15.0)
            .containsEntry("risk_level", "low")
            .containsEntry("requires_human", false)
            .containsEntry("auto_execute", true)
            .containsEntry("read_only", true)
            .containsEntry("deduplicate", false)
            .containsEntry("idempotency_key", null)
            .containsEntry("health_check", false);

        var notify = registry.get("notify.send").orElseThrow();
        assertThat(notify.metadata())
            .containsEntry("timeout_seconds", 15.0)
            .containsEntry("category", "script")
            .containsEntry("source_script", "scripts/notify.sh");
        assertThat(notify.freeTextFields()).containsExactlyInAnyOrder(
            "title",
            "content"
        );
        assertThat(registry.get("deploy.run").orElseThrow().metadata())
            .containsEntry("timeout_seconds", 300.0)
            .containsEntry("source_script", "scripts/deploy.sh");
        assertThat(registry.get("mihomo.upgrade").orElseThrow().metadata())
            .containsEntry("timeout_seconds", 180.0)
            .containsEntry("source_script", "scripts/upgrade-mihomo.sh");
    }
}
