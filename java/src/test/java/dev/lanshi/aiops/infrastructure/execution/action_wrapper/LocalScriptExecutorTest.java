package dev.lanshi.aiops.infrastructure.execution.action_wrapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.lanshi.aiops.infrastructure.execution.manifest.FileHashes;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class LocalScriptExecutorTest {

    @TempDir
    Path tempDir;

    private Path script(String name, String content) throws Exception {
        var scripts = tempDir.resolve("scripts");
        Files.createDirectories(scripts);
        var path = scripts.resolve(name);
        Files.writeString(path, content);
        return path;
    }

    @Test
    void runsScriptWithFixedArgvWorkingDirectoryAndDigest()
        throws Exception {
        var marker = tempDir.resolve("must-not-exist.marker");
        var script = script(
            "echo.sh",
            """
            #!/usr/bin/env bash
            printf 'cwd=%s\\n' "$PWD"
            printf 'argc=%s\\n' "$#"
            printf 'arg=%s\\n' "$1"
            printf 'err\\n' >&2
            exit 0
            """
        );
        var digest = FileHashes.sha256(script);
        var executor = new LocalScriptExecutor();
        var argument = "hello world;touch " + marker;
        var result = executor.run(
            script,
            List.of(argument),
            5.0,
            digest
        );
        assertThat(result)
            .containsEntry("exit_code", 0)
            .containsEntry("script", "echo.sh");
        assertThat(String.valueOf(result.get("stdout_summary")))
            .contains("cwd=" + tempDir.toAbsolutePath().normalize())
            .contains("argc=1")
            .contains("arg=" + argument);
        assertThat(result.get("stderr_summary")).isEqualTo("err\n");
        assertThat(marker).doesNotExist();
    }

    @Test
    void rejectsMissingScriptIntegrityMismatchAndNonZeroExit()
        throws Exception {
        var executor = new LocalScriptExecutor();
        assertThatThrownBy(() ->
            executor.run(
                tempDir.resolve("missing.sh"),
                List.of(),
                1.0,
                null
            )
        )
            .isInstanceOfSatisfying(ActionError.class, error -> {
                assertThat(error.code()).isEqualTo("EXECUTION_FAILED");
                assertThat(error.detailsMap())
                    .containsEntry("script", "missing.sh");
            });

        var script = script(
            "echo.sh",
            "#!/usr/bin/env bash\nexit 0\n"
        );
        assertThatThrownBy(() ->
            executor.run(
                script,
                List.of(),
                1.0,
                "b".repeat(64)
            )
        )
            .isInstanceOfSatisfying(ActionError.class, error -> {
                assertThat(error.code()).isEqualTo(
                    "SCRIPT_INTEGRITY_ERROR"
                );
                assertThat(error.exitCode()).isEqualTo(
                    ActionExitCodes.EXECUTION_FAILED
                );
                assertThat(error.detailsMap())
                    .containsEntry("script", "echo.sh");
            });

        var failing = script(
            "fail.sh",
            """
            #!/usr/bin/env bash
            printf 'token=topsecretvalue\\n' >&2
            exit 7
            """
        );
        assertThatThrownBy(() ->
            executor.run(failing, List.of(), 2.0, null)
        )
            .isInstanceOfSatisfying(ActionError.class, error -> {
                assertThat(error.code()).isEqualTo("SCRIPT_FAILED");
                assertThat(error.exitCode()).isEqualTo(
                    ActionExitCodes.EXECUTION_FAILED
                );
                assertThat(error.detailsMap())
                    .containsEntry("exit_code", 7)
                    .containsEntry("script", "fail.sh");
                var stderr = String.valueOf(
                    error.detailsMap().get("stderr_summary")
                );
                assertThat(stderr)
                    .doesNotContain("topsecretvalue")
                    .contains("REDACTED");
            });
    }

    @Test
    void timeoutMapsToDedicatedExitCode() throws Exception {
        var script = script(
            "slow.sh",
            "#!/usr/bin/env bash\nexec sleep 1\n"
        );
        var executor = new LocalScriptExecutor();
        var started = System.nanoTime();
        assertThatThrownBy(() ->
            executor.run(script, List.of(), 0.05, null)
        )
            .isInstanceOfSatisfying(ActionError.class, error -> {
                assertThat(error.code()).isEqualTo("TIMEOUT");
                assertThat(error.exitCode()).isEqualTo(
                    ActionExitCodes.TIMEOUT
                );
                assertThat(error.detailsMap())
                    .containsEntry("timeout_seconds", 0.05);
            });
        assertThat((System.nanoTime() - started) / 1_000_000.0)
            .isLessThan(1000.0);
    }
}
