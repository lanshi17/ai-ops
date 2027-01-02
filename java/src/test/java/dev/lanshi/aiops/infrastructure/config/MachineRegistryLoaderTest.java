package dev.lanshi.aiops.infrastructure.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class MachineRegistryLoaderTest {

    @TempDir
    Path tempDir;

    private Path write(String name, String content) throws Exception {
        var path = tempDir.resolve(name);
        Files.writeString(path, content);
        return path;
    }

    @Test
    void loadsDefinitionsResolvesAliasesAndExpandsManifestPaths()
        throws Exception {
        var registryPath = write(
            "machines.yaml",
            """
            schema_version: 1
            machines:
              - machine_id: local-a
                name: Local A
                transport: local
                manifest: manifests/local.yaml
              - machine_id: host-a
                name: Host A
                address: host-a.example.invalid
                transport: ssh
                environment: staging
                tags: [linux, prod]
                aliases: [prod-a]
                ssh_user: ops
                ssh_port: 2222
                ssh_key_env: AIOPS_HOST_A_KEY
                manifest: ${REGISTRY_ROOT:-manifests}/remote.yaml
            """
        );
        var registry = MachineRegistryLoader.load(registryPath);
        assertThat(registry.machines()).hasSize(2);
        var local = registry.findByMachineId("local-a");
        assertThat(local).isNotNull();
        assertThat(local.address()).isEqualTo("localhost");
        assertThat(local.enabled()).isTrue();
        assertThat(local.manifestPath()).isEqualTo(
            tempDir.resolve("manifests/local.yaml")
                .toAbsolutePath()
                .normalize()
        );
        var remote = registry.resolve("prod-a");
        assertThat(remote).isNotNull();
        assertThat(remote.machineId()).isEqualTo("host-a");
        assertThat(registry.resolve("host-a.example.invalid").machineId())
            .isEqualTo("host-a");
        assertThat(registry.resolve("missing")).isNull();
        assertThat(remote.environment()).isEqualTo("staging");
        assertThat(remote.tags()).containsExactly("linux", "prod");
        assertThat(remote.sshPort()).isEqualTo(2222);
        assertThat(remote.sshKeyEnv()).isEqualTo("AIOPS_HOST_A_KEY");
        assertThat(remote.manifestPath()).isEqualTo(
            tempDir.resolve("manifests/remote.yaml")
                .toAbsolutePath()
                .normalize()
        );
    }

    @Test
    void rejectsInvalidOrAmbiguousRegistries() throws Exception {
        var unknown = write(
            "unknown.yaml",
            """
            schema_version: 1
            machines:
              - machine_id: host-a
                transport: local
                unexpected: true
            """
        );
        assertThatThrownBy(() -> MachineRegistryLoader.load(unknown))
            .isInstanceOf(MachineConfigException.class)
            .hasMessageContaining("unknown fields");

        var transport = write(
            "transport.yaml",
            """
            schema_version: 1
            machines:
              - machine_id: host-a
                transport: telnet
            """
        );
        assertThatThrownBy(() -> MachineRegistryLoader.load(transport))
            .isInstanceOf(MachineConfigException.class)
            .hasMessageContaining("transport");

        var duplicateTarget = write(
            "duplicate-target.yaml",
            """
            schema_version: 1
            machines:
              - machine_id: host-a
                address: same.example.invalid
                transport: ssh
              - machine_id: host-b
                address: same.example.invalid
                transport: ssh
            """
        );
        assertThatThrownBy(() -> MachineRegistryLoader.load(duplicateTarget))
            .isInstanceOf(MachineConfigException.class)
            .hasMessageContaining("used by both");

        var badKeyEnv = write(
            "bad-key-env.yaml",
            """
            schema_version: 1
            machines:
              - machine_id: host-a
                address: host-a.example.invalid
                transport: ssh
                ssh_key_env: not-a-name!
            """
        );
        assertThatThrownBy(() -> MachineRegistryLoader.load(badKeyEnv))
            .isInstanceOf(MachineConfigException.class)
            .hasMessageContaining("ssh_key_env");

        var both = write(
            "both.yaml",
            """
            schema_version: 1
            machines:
              - machine_id: host-a
                transport: local
                manifest: a.yaml
                catalog: b.yaml
            """
        );
        assertThatThrownBy(() -> MachineRegistryLoader.load(both))
            .isInstanceOf(MachineConfigException.class)
            .hasMessageContaining("declare either manifest or catalog");
    }
}
