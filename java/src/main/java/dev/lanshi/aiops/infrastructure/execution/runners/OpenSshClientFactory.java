package dev.lanshi.aiops.infrastructure.execution.runners;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Concrete SSH adapter backed by fixed-argv OpenSSH CLI invocations.
 *
 * <p>Security properties: no local shell, BatchMode (no password prompts),
 * StrictHostKeyChecking=yes (reject unknown hosts), optional explicit
 * known_hosts/key file, opt-in identity only, validated host/username/port,
 * and a hard timeout enforced by the local process runner.
 */
public final class OpenSshClientFactory
    implements SshClientFactory, RemoteSshClientFactory {

    private static final Pattern USERNAME = Pattern.compile(
        "^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$"
    );

    private final CommandRunner commandRunner;
    private final Path knownHostsPath;

    public OpenSshClientFactory() {
        this(new ProcessCommandRunner(), null);
    }

    public OpenSshClientFactory(Path knownHostsPath) {
        this(new ProcessCommandRunner(), knownHostsPath);
    }

    public OpenSshClientFactory(
        CommandRunner commandRunner,
        Path knownHostsPath
    ) {
        this.commandRunner = commandRunner;
        this.knownHostsPath = knownHostsPath == null
            ? null
            : knownHostsPath.toAbsolutePath().normalize();
    }

    @Override
    public SshClient connect(
        String host,
        String username,
        String keyPath
    ) {
        return connect(host, username, keyPath, 22);
    }

    @Override
    public SshClient connect(
        String host,
        String username,
        String keyPath,
        int port
    ) {
        RunnerSupport.validateHost(host);
        if (port < 1 || port > 65535) {
            throw new RunnerError(
                "RUNNER_INVALID_TARGET",
                "Invalid SSH port"
            );
        }
        String cleanUser = username == null || username.isEmpty()
            ? null
            : username;
        if (
            cleanUser != null
                && !USERNAME.matcher(cleanUser).matches()
        ) {
            throw new RunnerError(
                "RUNNER_INVALID_TARGET",
                "Invalid SSH username"
            );
        }
        String cleanKey = keyPath == null || keyPath.isEmpty()
            ? null
            : keyPath;
        if (cleanKey != null && cleanKey.indexOf('\0') >= 0) {
            throw new RunnerError(
                "RUNNER_INVALID_TARGET",
                "Invalid SSH key path"
            );
        }
        if (
            knownHostsPath != null
                && !Files.isReadable(knownHostsPath)
        ) {
            throw new RunnerError(
                "RUNNER_UNAVAILABLE",
                "SSH known_hosts could not be loaded"
            );
        }
        return new OpenSshClient(
            commandRunner,
            host,
            cleanUser,
            cleanKey,
            port,
            knownHostsPath
        );
    }

    private static final class OpenSshClient implements SshClient {

        private final CommandRunner commandRunner;
        private final String host;
        private final String username;
        private final String keyPath;
        private final int port;
        private final Path knownHostsPath;

        private OpenSshClient(
            CommandRunner commandRunner,
            String host,
            String username,
            String keyPath,
            int port,
            Path knownHostsPath
        ) {
            this.commandRunner = commandRunner;
            this.host = host;
            this.username = username;
            this.keyPath = keyPath;
            this.port = port;
            this.knownHostsPath = knownHostsPath;
        }

        @Override
        public CommandResult execCommand(
            String command,
            double timeoutSeconds
        ) {
            if (timeoutSeconds <= 0) {
                throw new RunnerError(
                    "RUNNER_TIMEOUT",
                    "SSH command timed out"
                );
            }
            var argv = new ArrayList<String>();
            argv.add("ssh");
            argv.add("-o");
            argv.add("BatchMode=yes");
            argv.add("-o");
            argv.add("StrictHostKeyChecking=yes");
            if (knownHostsPath != null) {
                argv.add("-o");
                argv.add(
                    "UserKnownHostsFile=" + knownHostsPath
                );
            }
            if (keyPath != null) {
                argv.add("-i");
                argv.add(keyPath);
                argv.add("-o");
                argv.add("IdentitiesOnly=yes");
            }
            if (port != 22) {
                argv.add("-p");
                argv.add(String.valueOf(port));
            }
            argv.add("-o");
            argv.add(
                "ConnectTimeout=" + connectTimeoutSeconds(timeoutSeconds)
            );
            argv.add("-o");
            argv.add("LogLevel=ERROR");
            argv.add(
                username == null
                    ? host
                    : username + "@" + host
            );
            argv.add(command);
            return commandRunner.run(argv, timeoutSeconds);
        }

        @Override
        public void close() {
            // One ssh process is started per command and closed by the
            // process runner, so no persistent transport needs cleanup.
        }

        private static long connectTimeoutSeconds(double timeoutSeconds) {
            return Math.max(
                1L,
                (long) Math.ceil(timeoutSeconds)
            );
        }
    }
}
