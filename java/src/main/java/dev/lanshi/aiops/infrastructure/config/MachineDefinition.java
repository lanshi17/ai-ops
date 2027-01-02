package dev.lanshi.aiops.infrastructure.config;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * One machine declared by a deployment-side machine registry.
 */
public record MachineDefinition(
    String machineId,
    String name,
    String address,
    String transport,
    String environment,
    List<String> tags,
    List<String> aliases,
    boolean enabled,
    String description,
    String sshUser,
    int sshPort,
    String sshKeyEnv,
    Path manifestPath,
    Path catalogPath
) {

    private static final Pattern TARGET = Pattern.compile(
        "^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,255}$"
    );

    public MachineDefinition {
        tags = List.copyOf(tags);
        aliases = List.copyOf(aliases);
    }

    public List<String> identifiers() {
        var values = new ArrayList<String>();
        values.add(machineId);
        values.add(address);
        values.add(name);
        values.addAll(aliases);
        var result = new ArrayList<String>();
        for (var value : values) {
            if (
                value != null
                    && !value.isEmpty()
                    && TARGET.matcher(value).matches()
                    && !result.contains(value)
            ) {
                result.add(value);
            }
        }
        return List.copyOf(result);
    }
}
