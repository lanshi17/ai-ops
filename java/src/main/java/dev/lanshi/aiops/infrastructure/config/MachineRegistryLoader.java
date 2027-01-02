package dev.lanshi.aiops.infrastructure.config;

import dev.lanshi.aiops.infrastructure.execution.manifest.ScriptManifestException;
import dev.lanshi.aiops.infrastructure.execution.manifest.ScriptPathExpander;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import org.yaml.snakeyaml.error.YAMLException;

/**
 * Loads and validates the deployment-side machine registry.
 */
public final class MachineRegistryLoader {

    private static final Pattern MACHINE_ID = Pattern.compile(
        "^[a-z0-9][a-z0-9_.-]{0,63}$"
    );
    private static final Pattern ENVIRONMENT = Pattern.compile(
        "^[a-z0-9][a-z0-9_.-]{0,63}$"
    );
    private static final Pattern HOST = Pattern.compile(
        "^[A-Za-z0-9][A-Za-z0-9_.:-]{0,254}$"
    );
    private static final Pattern ENV_NAME = Pattern.compile(
        "^[A-Za-z_][A-Za-z0-9_]*$"
    );
    private static final Pattern TARGET = Pattern.compile(
        "^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,255}$"
    );
    private static final Set<String> ALLOWED_FIELDS = Set.of(
        "machine_id",
        "name",
        "address",
        "transport",
        "environment",
        "tags",
        "aliases",
        "enabled",
        "description",
        "ssh_user",
        "ssh_port",
        "ssh_key_env",
        "manifest",
        "catalog"
    );

    private MachineRegistryLoader() {}

    public static MachineRegistry load(Path registryPath) {
        var path = ScriptPathExpander
            .expandUserPath(registryPath)
            .toAbsolutePath()
            .normalize();
        String raw;
        try {
            raw = Files.readString(path, StandardCharsets.UTF_8);
        } catch (IOException exception) {
            throw new MachineConfigException(
                "unable to read machine registry " + path + ": "
                    + exception.getMessage(),
                exception
            );
        }
        Object document;
        try {
            document = new Yaml(new SafeConstructor(new LoaderOptions()))
                .load(raw);
        } catch (YAMLException exception) {
            throw new MachineConfigException(
                "machine registry is not valid YAML: " + exception.getMessage(),
                exception
            );
        }
        if (!(document instanceof Map<?, ?> rawDocument)) {
            throw new MachineConfigException(
                "machine registry root must be an object"
            );
        }
        var root = stringKeyed(rawDocument);
        if (
            !(root.get("schema_version") instanceof Number version)
                || version.doubleValue() != 1.0
        ) {
            throw new MachineConfigException(
                "machine registry schema_version must be 1"
            );
        }
        if (!(root.get("machines") instanceof List<?> entries) || entries.isEmpty()) {
            throw new MachineConfigException(
                "machine registry machines must be a non-empty list"
            );
        }
        var definitions = new ArrayList<MachineDefinition>();
        var seenIds = new java.util.HashSet<String>();
        for (int index = 0; index < entries.size(); index++) {
            if (!(entries.get(index) instanceof Map<?, ?> rawEntry)) {
                throw new MachineConfigException(
                    "machine entry #" + index + " must be an object"
                );
            }
            var entry = stringKeyed(rawEntry);
            var unknown = new TreeSet<String>();
            for (var key : entry.keySet()) {
                if (!ALLOWED_FIELDS.contains(key)) {
                    unknown.add(key);
                }
            }
            if (!unknown.isEmpty()) {
                throw new MachineConfigException(
                    "machine entry #" + index + ": unknown fields: "
                        + String.join(", ", unknown)
                );
            }
            var machineId = entry.get("machine_id");
            if (
                !(machineId instanceof String id)
                    || !MACHINE_ID.matcher(id).matches()
            ) {
                throw new MachineConfigException(
                    "machine entry #" + index + ": machine_id must match "
                        + MACHINE_ID.pattern()
                );
            }
            if (!seenIds.add(id)) {
                throw new MachineConfigException(
                    "duplicate machine_id: " + id
                );
            }
            var transportValue = entry.containsKey("transport")
                ? entry.get("transport")
                : "local";
            if (
                !(transportValue instanceof String transport)
                    || (!transport.equals("local") && !transport.equals("ssh"))
            ) {
                throw new MachineConfigException(
                    "machine " + id + ": transport must be local or ssh"
                );
            }
            var rawName = truthyOr(entry.get("name"), id);
            var name = cleanText(
                rawName,
                "machine " + id + " name",
                128
            );
            var rawAddress = entry.get("address");
            if (rawAddress == null && transport.equals("local")) {
                rawAddress = "localhost";
            }
            var address = cleanText(
                rawAddress,
                "machine " + id + " address",
                255
            );
            if (!HOST.matcher(address).matches()) {
                throw new MachineConfigException(
                    "machine " + id + ": invalid address"
                );
            }
            var rawEnvironment = truthyOr(
                entry.get("environment"),
                "production"
            );
            var environment = cleanText(
                rawEnvironment,
                "machine " + id + " environment",
                64
            );
            if (!ENVIRONMENT.matcher(environment).matches()) {
                throw new MachineConfigException(
                    "machine " + id + ": invalid environment"
                );
            }
            var tags = stringList(
                entry.get("tags"),
                "machine " + id + " tags"
            );
            var aliases = stringList(
                entry.get("aliases"),
                "machine " + id + " aliases"
            );
            for (var alias : aliases) {
                if (!TARGET.matcher(alias).matches()) {
                    throw new MachineConfigException(
                        "machine " + id + ": invalid alias '" + alias + "'"
                    );
                }
            }
            boolean enabled = true;
            if (entry.containsKey("enabled")) {
                if (!(entry.get("enabled") instanceof Boolean bool)) {
                    throw new MachineConfigException(
                        "machine " + id + ": enabled must be a boolean"
                    );
                }
                enabled = bool;
            }
            String description = null;
            if (entry.get("description") != null) {
                description = cleanText(
                    entry.get("description"),
                    "machine " + id + " description",
                    2000
                );
            }
            String sshUser = null;
            if (entry.get("ssh_user") != null) {
                sshUser = cleanText(
                    entry.get("ssh_user"),
                    "machine " + id + " ssh_user",
                    128
                );
            }
            int sshPort = 22;
            if (entry.containsKey("ssh_port")) {
                var rawPort = entry.get("ssh_port");
                if (
                    rawPort instanceof Boolean
                        || !(rawPort instanceof Integer || rawPort instanceof Long)
                        || ((Number) rawPort).intValue() < 1
                        || ((Number) rawPort).intValue() > 65535
                ) {
                    throw new MachineConfigException(
                        "machine " + id
                            + ": ssh_port must be between 1 and 65535"
                    );
                }
                sshPort = ((Number) rawPort).intValue();
            }
            String sshKeyEnv = null;
            if (entry.get("ssh_key_env") != null) {
                if (
                    !(entry.get("ssh_key_env") instanceof String keyEnv)
                        || !ENV_NAME.matcher(keyEnv).matches()
                ) {
                    throw new MachineConfigException(
                        "machine " + id
                            + ": ssh_key_env must be an environment variable name"
                    );
                }
                sshKeyEnv = (String) entry.get("ssh_key_env");
            }
            Path manifestPath = null;
            Path catalogPath = null;
            if (entry.get("manifest") != null) {
                try {
                    manifestPath = ScriptPathExpander.expandPath(
                        entry.get("manifest"),
                        path.getParent()
                    );
                } catch (ScriptManifestException exception) {
                    throw new MachineConfigException(
                        "machine " + id + ": " + exception.getMessage(),
                        exception
                    );
                }
            }
            if (entry.get("catalog") != null) {
                if (manifestPath != null) {
                    throw new MachineConfigException(
                        "machine " + id
                            + ": declare either manifest or catalog, not both"
                    );
                }
                try {
                    catalogPath = ScriptPathExpander.expandPath(
                        entry.get("catalog"),
                        path.getParent()
                    );
                } catch (ScriptManifestException exception) {
                    throw new MachineConfigException(
                        "machine " + id + ": " + exception.getMessage(),
                        exception
                    );
                }
            }
            definitions.add(
                new MachineDefinition(
                    id,
                    name,
                    address,
                    transport,
                    environment,
                    tags,
                    aliases,
                    enabled,
                    description,
                    sshUser,
                    sshPort,
                    sshKeyEnv,
                    manifestPath,
                    catalogPath
                )
            );
        }
        return new MachineRegistry(definitions);
    }

    private static String cleanText(
        Object value,
        String fieldName,
        int maxLength
    ) {
        if (!(value instanceof String raw) || raw.isBlank()) {
            throw new MachineConfigException(
                fieldName + " must be a non-empty string"
            );
        }
        var text = raw.strip();
        for (int index = 0; index < text.length(); index++) {
            char character = text.charAt(index);
            if (character < 32 || character == 127) {
                throw new MachineConfigException(
                    fieldName + " must not contain control characters"
                );
            }
        }
        if (text.length() > maxLength) {
            throw new MachineConfigException(
                fieldName + " exceeds " + maxLength + " characters"
            );
        }
        return text;
    }

    private static List<String> stringList(Object value, String fieldName) {
        if (value == null) {
            return List.of();
        }
        if (!(value instanceof List<?> list)) {
            throw new MachineConfigException(
                fieldName + " must be a list of strings"
            );
        }
        var items = new ArrayList<String>();
        for (var item : list) {
            var text = cleanText(item, fieldName, 64);
            if (!items.contains(text)) {
                items.add(text);
            }
        }
        return List.copyOf(items);
    }

    private static Object truthyOr(Object value, Object fallback) {
        if (value == null) {
            return fallback;
        }
        if (value instanceof String text && text.isEmpty()) {
            return fallback;
        }
        if (value instanceof Boolean bool && !bool) {
            return fallback;
        }
        return value;
    }

    private static Map<String, Object> stringKeyed(Map<?, ?> raw) {
        var result = new LinkedHashMap<String, Object>();
        raw.forEach((key, value) ->
            result.put(String.valueOf(key), value)
        );
        return result;
    }
}
