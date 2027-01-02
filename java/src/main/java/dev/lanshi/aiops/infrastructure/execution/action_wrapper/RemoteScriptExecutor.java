package dev.lanshi.aiops.infrastructure.execution.action_wrapper;

import dev.lanshi.aiops.infrastructure.config.MachineDefinition;
import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.execution.runners.RemoteSshClientFactory;
import dev.lanshi.aiops.infrastructure.execution.runners.OpenSshClientFactory;
import dev.lanshi.aiops.infrastructure.execution.runners.RunnerError;
import dev.lanshi.aiops.infrastructure.execution.runners.RunnerSupport;
import dev.lanshi.aiops.infrastructure.execution.runners.SshClient;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Executes a manifest script on a remote machine over SSH using quoted fixed
 * argv tokens and optional remote SHA-256 verification before execution.
 */
public final class RemoteScriptExecutor implements ScriptExecutor {

    private static final Pattern SHA256 = Pattern.compile(
        "^[0-9a-f]{64}$"
    );

    private final MachineDefinition machine;
    private final Settings settings;
    private final RemoteSshClientFactory sshFactory;
    private final Map<String, String> environment;

    public RemoteScriptExecutor(
        MachineDefinition machine,
        Settings settings
    ) {
        this(
            machine,
            settings,
            new OpenSshClientFactory(
                settings.sshKnownHosts() == null
                    ? null
                    : Path.of(settings.sshKnownHosts())
            ),
            System.getenv()
        );
    }

    public RemoteScriptExecutor(
        MachineDefinition machine,
        Settings settings,
        RemoteSshClientFactory sshFactory
    ) {
        this(machine, settings, sshFactory, System.getenv());
    }

    public RemoteScriptExecutor(
        MachineDefinition machine,
        Settings settings,
        RemoteSshClientFactory sshFactory,
        Map<String, String> environment
    ) {
        this.machine = machine;
        this.settings = settings;
        this.sshFactory = sshFactory;
        this.environment = Map.copyOf(environment);
    }

    @Override
    public Map<String, Object> run(
        Path scriptPath,
        List<String> args,
        double timeoutSeconds,
        String expectedSha256
    ) {
        var pathText = scriptPath.toString();
        var scriptName = scriptPath.getFileName().toString();
        var client = connect(timeoutSeconds);
        try {
            if (expectedSha256 != null) {
                var actual = remoteSha256(
                    client,
                    pathText,
                    timeoutSeconds
                );
                if (!actual.equals(expectedSha256)) {
                    throw new ActionError(
                        "SCRIPT_INTEGRITY_ERROR",
                        "Registered script does not match the manifest sha256",
                        ActionExitCodes.EXECUTION_FAILED,
                        Map.of("script", scriptName)
                    );
                }
            } else {
                checkExists(client, pathText, timeoutSeconds);
            }
            var parent = scriptPath.getParent() == null
                ? Path.of("").toAbsolutePath().toString()
                : scriptPath.getParent().getParent() == null
                    ? ""
                    : scriptPath.getParent().getParent().toString();
            var tokens = new ArrayList<String>();
            tokens.add(pathText);
            if (args != null) {
                tokens.addAll(args);
            }
            var command = "cd -- "
                + RunnerSupport.shellQuote(parent)
                + " && bash "
                + String.join(
                    " ",
                    tokens.stream()
                        .map(RunnerSupport::shellQuote)
                        .toList()
                );
            var completed = execCommand(
                client,
                command,
                timeoutSeconds
            );
            var result = new LinkedHashMap<String, Object>();
            result.put("exit_code", completed.exitCode());
            result.put(
                "stdout_summary",
                RunnerSupport.cleanOutput(completed.stdout(), 2048)
            );
            result.put(
                "stderr_summary",
                RunnerSupport.cleanOutput(completed.stderr(), 2048)
            );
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
        } finally {
            try {
                client.close();
            } catch (RuntimeException ignored) {
                // Cleanup failure must not mask the script result.
            }
        }
    }

    private SshClient connect(double timeoutSeconds) {
        var username = username();
        var keyPath = keyPath();
        int port = machine.sshPort() > 0 ? machine.sshPort() : 22;
        if (sshFactory == null) {
            throw new ActionError(
                "EXECUTION_FAILED",
                "SSH runner dependency is not installed"
            );
        }
        try {
            return sshFactory.connect(
                machine.address(),
                username,
                keyPath,
                port
            );
        } catch (ActionError error) {
            throw error;
        } catch (RuntimeException exception) {
            if (RunnerSupport.nameContains(exception, "timeout")) {
                throw new ActionError(
                    "TIMEOUT",
                    "SSH connection timed out",
                    ActionExitCodes.TIMEOUT,
                    Map.of("timeout_seconds", timeoutSeconds)
                );
            }
            throw new ActionError(
                "EXECUTION_FAILED",
                "SSH connection failed"
            );
        }
    }

    private String username() {
        if (
            machine.sshUser() != null && !machine.sshUser().isBlank()
        ) {
            return machine.sshUser();
        }
        var fromEnvironment = environment.get("AIOPS_SSH_USER");
        return fromEnvironment == null || fromEnvironment.isBlank()
            ? null
            : fromEnvironment;
    }

    private String keyPath() {
        if (
            machine.sshKeyEnv() != null && !machine.sshKeyEnv().isBlank()
        ) {
            var value = environment.get(machine.sshKeyEnv());
            if (value == null || value.isEmpty()) {
                throw new ActionError(
                    "EXECUTION_FAILED",
                    "SSH key environment variable is not set",
                    ActionExitCodes.EXECUTION_FAILED,
                    Map.of("ssh_key_env", machine.sshKeyEnv())
                );
            }
            return value;
        }
        var fromEnvironment = environment.get("AIOPS_SSH_KEY_PATH");
        return fromEnvironment == null || fromEnvironment.isBlank()
            ? null
            : fromEnvironment;
    }

    private static dev.lanshi.aiops.infrastructure.execution.runners.CommandResult execCommand(
        SshClient client,
        String command,
        double timeoutSeconds
    ) {
        try {
            return client.execCommand(command, timeoutSeconds);
        } catch (ActionError error) {
            throw error;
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
                "SSH command failed"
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
                "SSH command failed"
            );
        }
    }

    private static String remoteSha256(
        SshClient client,
        String pathText,
        double timeoutSeconds
    ) {
        var command = "sha256sum -- "
            + RunnerSupport.shellQuote(pathText);
        var completed = execCommand(client, command, timeoutSeconds);
        var scriptName = Path.of(pathText).getFileName().toString();
        if (completed.exitCode() != 0) {
            throw new ActionError(
                "EXECUTION_FAILED",
                "Registered script could not be read",
                ActionExitCodes.EXECUTION_FAILED,
                Map.of("script", scriptName)
            );
        }
        var stripped = completed.stdout().strip();
        var parts = stripped.isEmpty()
            ? new String[0]
            : stripped.split("\\s+");
        var digest = parts.length == 0
            ? ""
            : parts[0].toLowerCase(Locale.ROOT);
        if (!SHA256.matcher(digest).matches()) {
            throw new ActionError(
                "EXECUTION_FAILED",
                "Remote sha256sum output was invalid",
                ActionExitCodes.EXECUTION_FAILED,
                Map.of("script", scriptName)
            );
        }
        return digest;
    }

    private static void checkExists(
        SshClient client,
        String pathText,
        double timeoutSeconds
    ) {
        var command = "test -f -- "
            + RunnerSupport.shellQuote(pathText);
        var completed = execCommand(client, command, timeoutSeconds);
        if (completed.exitCode() != 0) {
            var scriptName = Path.of(pathText).getFileName().toString();
            throw new ActionError(
                "EXECUTION_FAILED",
                "Registered script is missing",
                ActionExitCodes.EXECUTION_FAILED,
                Map.of("script", scriptName)
            );
        }
    }
}
