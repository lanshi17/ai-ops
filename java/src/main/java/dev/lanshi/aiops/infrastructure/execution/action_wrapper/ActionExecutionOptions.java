package dev.lanshi.aiops.infrastructure.execution.action_wrapper;

import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.execution.runners.DockerRunner;
import dev.lanshi.aiops.infrastructure.execution.runners.KubernetesRunner;
import dev.lanshi.aiops.infrastructure.execution.runners.LinuxRunner;
import dev.lanshi.aiops.infrastructure.execution.runners.OpenSshClientFactory;
import dev.lanshi.aiops.infrastructure.execution.runners.RemoteSshClientFactory;
import java.nio.file.Path;
import java.util.Map;

/**
 * Injectable runner/executor set used to wire executable Action definitions.
 */
public record ActionExecutionOptions(
    LinuxRunner linuxRunner,
    DockerRunner dockerRunner,
    KubernetesRunner kubernetesRunner,
    ScriptExecutor localScriptExecutor,
    RemoteSshClientFactory sshFactory,
    Map<String, String> environment
) {

    public ActionExecutionOptions {
        environment = environment == null ? Map.of() : Map.copyOf(environment);
    }

    public static ActionExecutionOptions defaults(Settings settings) {
        var environment = System.getenv();
        var sshFactory = new OpenSshClientFactory(
            settings.sshKnownHosts() == null
                ? null
                : Path.of(settings.sshKnownHosts())
        );
        var linux = new LinuxRunner(
            settings.linuxAllowedHosts(),
            null,
            sshFactory,
            nonEmpty(environment.get("AIOPS_SSH_USER")),
            nonEmpty(environment.get("AIOPS_SSH_KEY_PATH"))
        );
        return new ActionExecutionOptions(
            linux,
            new DockerRunner(settings.dockerAllowedContainers()),
            new KubernetesRunner(settings.k8sAllowedNamespaces()),
            new LocalScriptExecutor(),
            sshFactory,
            environment
        );
    }

    private static String nonEmpty(String value) {
        return value == null || value.isEmpty() ? null : value;
    }
}
