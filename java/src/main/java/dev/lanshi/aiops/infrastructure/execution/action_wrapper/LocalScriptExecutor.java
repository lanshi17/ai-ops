package dev.lanshi.aiops.infrastructure.execution.action_wrapper;

import dev.lanshi.aiops.infrastructure.execution.manifest.FileHashes;
import dev.lanshi.aiops.infrastructure.execution.runners.CommandRunner;
import dev.lanshi.aiops.infrastructure.execution.runners.ProcessCommandRunner;
import dev.lanshi.aiops.infrastructure.execution.runners.RunnerError;
import dev.lanshi.aiops.infrastructure.execution.runners.RunnerSupport;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Runs a manifest script locally with fixed argv, optional digest verification
 * and bounded output. Scripts are invoked directly via bash without shell
 * interpolation of arguments.
 */
public final class LocalScriptExecutor implements ScriptExecutor {

    private final CommandRunner commandRunner;

    public LocalScriptExecutor() {
        this(new ProcessCommandRunner());
    }

    public LocalScriptExecutor(CommandRunner commandRunner) {
        this.commandRunner = commandRunner;
    }

    @Override
    public Map<String, Object> run(
        Path scriptPath,
        List<String> args,
        double timeoutSeconds,
        String expectedSha256
    ) {
        String scriptName = scriptPath.getFileName().toString();
        if (!Files.isRegularFile(scriptPath)) {
            throw new ActionError(
                "EXECUTION_FAILED",
                "Registered script is missing",
                ActionExitCodes.EXECUTION_FAILED,
                Map.of("script", scriptName)
            );
        }
        if (expectedSha256 != null) {
            String actual;
            try {
                actual = FileHashes.sha256(scriptPath);
            } catch (IOException exception) {
                throw new ActionError(
                    "EXECUTION_FAILED",
                    "Registered script could not be read",
                    ActionExitCodes.EXECUTION_FAILED,
                    Map.of("script", scriptName)
                );
            }
            if (!actual.equals(expectedSha256)) {
                throw new ActionError(
                    "SCRIPT_INTEGRITY_ERROR",
                    "Registered script does not match the manifest sha256",
                    ActionExitCodes.EXECUTION_FAILED,
                    Map.of("script", scriptName)
                );
            }
        }
        var argv = new ArrayList<String>();
        argv.add("bash");
        argv.add(scriptPath.toString());
        if (args != null) {
            argv.addAll(args);
        }
        Path workingDirectory = scriptPath.getParent() == null
            ? null
            : scriptPath.getParent().getParent();
        var completed = execute(
            argv,
            timeoutSeconds,
            workingDirectory
        );
        var stdoutSummary = RunnerSupport.cleanOutput(
            completed.stdout(),
            2048
        );
        var stderrSummary = RunnerSupport.cleanOutput(
            completed.stderr(),
            2048
        );
        var result = new LinkedHashMap<String, Object>();
        result.put("exit_code", completed.exitCode());
        result.put("stdout_summary", stdoutSummary);
        result.put("stderr_summary", stderrSummary);
        result.put("script", scriptName);
        if (completed.exitCode() != 0) {
            throw new ActionError(
                "SCRIPT_FAILED",
                "Script exited with a non-zero status",
                ActionExitCodes.EXECUTION_FAILED,
                result
            );
        }
        return result;
    }

    private dev.lanshi.aiops.infrastructure.execution.runners.CommandResult execute(
        List<String> argv,
        double timeoutSeconds,
        Path workingDirectory
    ) {
        try {
            return commandRunner.run(
                argv,
                timeoutSeconds,
                workingDirectory
            );
        } catch (RunnerError error) {
            if ("RUNNER_TIMEOUT".equals(error.code())) {
                throw new ActionError(
                    "TIMEOUT",
                    "Script action timed out",
                    ActionExitCodes.TIMEOUT,
                    Map.of("timeout_seconds", timeoutSeconds)
                );
            }
            throw new ActionError(
                "EXECUTION_FAILED",
                "Script could not be started",
                ActionExitCodes.EXECUTION_FAILED,
                null
            );
        } catch (RuntimeException exception) {
            if (RunnerSupport.nameContains(exception, "timeout")) {
                throw new ActionError(
                    "TIMEOUT",
                    "Script action timed out",
                    ActionExitCodes.TIMEOUT,
                    Map.of("timeout_seconds", timeoutSeconds)
                );
            }
            throw new ActionError(
                "EXECUTION_FAILED",
                "Script could not be started",
                ActionExitCodes.EXECUTION_FAILED,
                null
            );
        }
    }
}
