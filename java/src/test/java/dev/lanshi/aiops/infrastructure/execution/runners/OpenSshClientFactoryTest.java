package dev.lanshi.aiops.infrastructure.execution.runners;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class OpenSshClientFactoryTest {

    @TempDir
    Path tempDir;

    @Test
    void buildsFixedArgvWithHostKeyAndKeySettings() throws Exception {
        var knownHosts = tempDir.resolve("known_hosts");
        Files.writeString(knownHosts, "bastion-host ssh-ed25519 AAAA\n");
        var calls = new ArrayList<MapEntry>();
        CommandRunner commandRunner = (argv, timeout) -> {
            calls.add(new MapEntry(List.copyOf(argv), timeout));
            return new CommandResult(0, "ok", "");
        };
        var factory = new OpenSshClientFactory(
            commandRunner,
            knownHosts
        );
        var client = factory.connect(
            "bastion-host",
            "aiops",
            "/run/secrets/key",
            2222
        );
        var result = client.execCommand(
            "sudo systemctl restart nginx",
            8.0
        );
        assertThat(result)
            .isEqualTo(new CommandResult(0, "ok", ""));
        assertThat(calls).hasSize(1);
        assertThat(calls.getFirst().argv()).containsExactly(
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "UserKnownHostsFile=" + knownHosts.toAbsolutePath().normalize(),
            "-i",
            "/run/secrets/key",
            "-o",
            "IdentitiesOnly=yes",
            "-p",
            "2222",
            "-o",
            "ConnectTimeout=8",
            "-o",
            "LogLevel=ERROR",
            "aiops@bastion-host",
            "sudo systemctl restart nginx"
        );
        assertThat(calls.getFirst().timeout()).isEqualTo(8.0);
        client.close();
    }

    @Test
    void defaultPortAndNoKeyOmitOptionalArgumentsAndValidateTargets() {
        var calls = new ArrayList<MapEntry>();
        CommandRunner commandRunner = (argv, timeout) -> {
            calls.add(new MapEntry(List.copyOf(argv), timeout));
            return new CommandResult(0, "ok", "");
        };
        var factory = new OpenSshClientFactory(commandRunner, null);
        var client = factory.connect("host-a.example.invalid", null, null);
        client.execCommand("systemctl is-active nginx", 0.1);
        assertThat(calls.getFirst().argv()).containsExactly(
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "ConnectTimeout=1",
            "-o",
            "LogLevel=ERROR",
            "host-a.example.invalid",
            "systemctl is-active nginx"
        );
        assertThat(calls.getFirst().argv())
            .doesNotContain("-p", "-i", "IdentitiesOnly=yes");

        assertThatThrownBy(() ->
            factory.connect("bad host;x", "aiops", null, 22)
        )
            .isInstanceOfSatisfying(RunnerError.class, error -> {
                assertThat(error.code()).isEqualTo(
                    "RUNNER_INVALID_TARGET"
                );
                assertThat(error.getMessage()).contains(
                    "Invalid host target"
                );
            });
        assertThatThrownBy(() ->
            factory.connect(
                "host-a.example.invalid",
                "-oProxyCommand=evil",
                null,
                22
            )
        )
            .isInstanceOfSatisfying(RunnerError.class, error -> {
                assertThat(error.code()).isEqualTo(
                    "RUNNER_INVALID_TARGET"
                );
                assertThat(error.getMessage()).contains(
                    "Invalid SSH username"
                );
            });
        assertThatThrownBy(() ->
            factory.connect(
                "host-a.example.invalid",
                "aiops",
                null,
                70000
            )
        )
            .isInstanceOfSatisfying(RunnerError.class, error ->
                assertThat(error.code()).isEqualTo(
                    "RUNNER_INVALID_TARGET"
                )
            );
    }

    @Test
    void missingKnownHostsFileIsReportedAsUnavailable() {
        var factory = new OpenSshClientFactory(
            (argv, timeout) -> new CommandResult(0, "", ""),
            tempDir.resolve("missing-known-hosts")
        );
        assertThatThrownBy(() ->
            factory.connect(
                "host-a.example.invalid",
                "aiops",
                null,
                22
            )
        )
            .isInstanceOfSatisfying(RunnerError.class, error -> {
                assertThat(error.code()).isEqualTo("RUNNER_UNAVAILABLE");
                assertThat(error.getMessage()).contains(
                    "SSH known_hosts could not be loaded"
                );
            });
    }

    private record MapEntry(List<String> argv, double timeout) {}
}
