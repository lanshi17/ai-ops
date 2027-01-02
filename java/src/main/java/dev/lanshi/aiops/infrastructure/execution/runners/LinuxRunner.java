package dev.lanshi.aiops.infrastructure.execution.runners;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Executes fixed Linux service operations locally or over SSH, never command
 * strings built from caller input.
 */
public final class LinuxRunner {

    private final Set<String> allowedHosts;
    private final Set<String> localHosts;
    private final CommandRunner commandRunner;
    private final SshClientFactory sshFactory;
    private final String sshUser;
    private final String sshKeyPath;

    public LinuxRunner(Collection<String> allowedHosts) {
        this(allowedHosts, null, null, null, null);
    }

    public LinuxRunner(
        Collection<String> allowedHosts,
        CommandRunner commandRunner
    ) {
        this(allowedHosts, commandRunner, null, null, null);
    }

    public LinuxRunner(
        Collection<String> allowedHosts,
        CommandRunner commandRunner,
        SshClientFactory sshFactory,
        String sshUser,
        String sshKeyPath
    ) {
        this(
            allowedHosts,
            defaultLocalHosts(),
            commandRunner,
            sshFactory,
            sshUser,
            sshKeyPath
        );
    }

    public LinuxRunner(
        Collection<String> allowedHosts,
        Collection<String> localHosts,
        CommandRunner commandRunner,
        SshClientFactory sshFactory,
        String sshUser,
        String sshKeyPath
    ) {
        this.allowedHosts = Set.copyOf(allowedHosts);
        this.localHosts = Set.copyOf(localHosts);
        this.commandRunner = commandRunner == null
            ? new ProcessCommandRunner()
            : commandRunner;
        this.sshFactory = sshFactory == null
            ? new OpenSshClientFactory()
            : sshFactory;
        this.sshUser = sshUser;
        this.sshKeyPath = sshKeyPath;
    }

    public java.util.Map<String, Object> restartService(
        String target,
        String service
    ) {
        return restartService(target, service, 30.0);
    }

    public java.util.Map<String, Object> restartService(
        String target,
        String service,
        double timeoutSeconds
    ) {
        var cleanService = RunnerSupport.validateService(service);
        var command = "sudo systemctl restart "
            + RunnerSupport.shellQuote(cleanService);
        var completed = execute(
            target,
            List.of("systemctl", "restart", cleanService),
            command,
            timeoutSeconds
        );
        int exitCode = completed.exitCode();
        var stdout = RunnerSupport.cleanOutput(completed.stdout());
        var stderr = RunnerSupport.cleanOutput(completed.stderr());
        if (exitCode != 0) {
            var details = new LinkedHashMap<String, Object>();
            details.put("exit_code", exitCode);
            details.put("stderr", stderr);
            throw new RunnerError(
                "RUNNER_COMMAND_FAILED",
                "Service restart failed",
                exitCode,
                details
            );
        }
        var result = new LinkedHashMap<String, Object>();
        result.put("host", target);
        result.put("service", cleanService);
        result.put("operation", "restart");
        result.put("exit_code", exitCode);
        result.put("stdout", stdout);
        result.put("stderr", stderr);
        return result;
    }

    public java.util.Map<String, Object> serviceStatus(
        String target,
        String service
    ) {
        return serviceStatus(target, service, 15.0);
    }

    public java.util.Map<String, Object> serviceStatus(
        String target,
        String service,
        double timeoutSeconds
    ) {
        var cleanService = RunnerSupport.validateService(service);
        var command = "systemctl is-active "
            + RunnerSupport.shellQuote(cleanService);
        var completed = execute(
            target,
            List.of("systemctl", "is-active", cleanService),
            command,
            timeoutSeconds
        );
        int exitCode = completed.exitCode();
        var state = RunnerSupport.cleanOutput(completed.stdout(), 128).strip();
        if (state.isEmpty()) {
            state = "unknown";
        }
        var stderr = RunnerSupport.cleanOutput(completed.stderr(), 512);
        var result = new LinkedHashMap<String, Object>();
        result.put("host", target);
        result.put("service", cleanService);
        result.put("operation", "status");
        result.put("healthy", exitCode == 0 && "active".equals(state));
        result.put("state", state);
        result.put("stderr", stderr);
        result.put("exit_code", exitCode);
        return result;
    }

    private CommandResult execute(
        String target,
        List<String> argv,
        String remoteCommand,
        double timeoutSeconds
    ) {
        var host = checkHost(target);
        if (timeoutSeconds <= 0) {
            throw new RunnerError(
                "RUNNER_TIMEOUT",
                "Linux operation timed out"
            );
        }
        if (localHosts.contains(host)) {
            return runLocal(argv, timeoutSeconds);
        }
        return sshExec(host, remoteCommand, timeoutSeconds);
    }

    private CommandResult runLocal(
        List<String> argv,
        double timeoutSeconds
    ) {
        try {
            return commandRunner.run(argv, timeoutSeconds);
        } catch (RunnerError error) {
            throw error;
        } catch (RuntimeException exception) {
            if (RunnerSupport.nameContains(exception, "timeout")) {
                throw new RunnerError(
                    "RUNNER_TIMEOUT",
                    "Linux command timed out"
                );
            }
            if (
                RunnerSupport.nameContains(exception, "filenotfound")
                    || RunnerSupport.nameContains(exception, "unavailable")
            ) {
                throw new RunnerError(
                    "RUNNER_UNAVAILABLE",
                    "Linux command unavailable"
                );
            }
            throw new RunnerError(
                "RUNNER_UNAVAILABLE",
                "Linux command could not be started"
            );
        }
    }

    private String checkHost(String target) {
        RunnerSupport.validateHost(target);
        RunnerSupport.ensureAllowed(
            target,
            allowedHosts,
            "linux_host"
        );
        return target;
    }

    private CommandResult sshExec(
        String target,
        String command,
        double timeoutSeconds
    ) {
        if (sshFactory == null) {
            throw new RunnerError(
                "RUNNER_UNAVAILABLE",
                "SSH runner dependency is not installed"
            );
        }
        SshClient client;
        try {
            client = sshFactory.connect(target, sshUser, sshKeyPath);
        } catch (RunnerError error) {
            throw error;
        } catch (RuntimeException exception) {
            throw new RunnerError(
                "RUNNER_COMMAND_FAILED",
                "SSH connection failed"
            );
        }
        try {
            return client.execCommand(command, timeoutSeconds);
        } catch (RunnerError error) {
            throw error;
        } catch (RuntimeException exception) {
            if (RunnerSupport.nameContains(exception, "timeout")) {
                throw new RunnerError(
                    "RUNNER_TIMEOUT",
                    "SSH command timed out"
                );
            }
            throw new RunnerError(
                "RUNNER_COMMAND_FAILED",
                "SSH command failed"
            );
        } finally {
            try {
                client.close();
            } catch (RuntimeException ignored) {
                // Cleanup failure must not mask the command result.
            }
        }
    }

    private static Set<String> defaultLocalHosts() {
        var hosts = new LinkedHashSet<String>();
        hosts.add("localhost");
        hosts.add("local");
        hosts.add("127.0.0.1");
        hosts.add("::1");
        try {
            hosts.add(InetAddress.getLocalHost().getHostName());
        } catch (UnknownHostException ignored) {
            // The fixed loopback aliases remain available when hostname
            // resolution fails.
        }
        return hosts;
    }
}
