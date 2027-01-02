package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Request model for registering a machine.
 */
public record MachineCreate(
    @JsonProperty("machine_id") String machineId,
    @JsonProperty("name") String name,
    @JsonProperty("address") String address,
    @JsonProperty("transport") String transport,
    @JsonProperty("environment") String environment,
    @JsonProperty("tags") List<String> tags,
    @JsonProperty("aliases") List<String> aliases,
    @JsonProperty("enabled") Boolean enabled,
    @JsonProperty("description") String description,
    @JsonProperty("ssh_user") String sshUser,
    @JsonProperty("ssh_port") Integer sshPort,
    @JsonProperty("ssh_key_env") String sshKeyEnv,
    @JsonProperty("manifest_path") String manifestPath
) {

    private static final Pattern MACHINE_ID_PATTERN = Pattern.compile(
        "^[a-z0-9][a-z0-9_.-]{0,63}$"
    );
    private static final Set<String> TRANSPORTS = Set.of("local", "ssh");

    public MachineCreate {
        if (machineId == null) {
            throw new ValidationException(
                "machine_id",
                "Field required",
                "missing"
            );
        }
        machineId = ContractChecks.requiredTrimmed(
            machineId,
            "machine_id",
            64
        ).toLowerCase();
        if (!MACHINE_ID_PATTERN.matcher(machineId).matches()) {
            throw new ValidationException(
                "machine_id",
                "machine_id has invalid format",
                "value_error"
            );
        }
        name = ContractChecks.optionalStrippedAllowEmpty(name, "name", 128);
        address = ContractChecks.optionalStrippedAllowEmpty(
            address,
            "address",
            255
        );
        transport = ContractChecks.literal(
            transport,
            "transport",
            TRANSPORTS,
            "local",
            "Input should be 'local' or 'ssh'"
        );
        environment = ContractChecks.optionalStrippedAllowEmpty(
            environment == null ? "production" : environment,
            "environment",
            64
        );
        tags = tags == null ? List.of() : List.copyOf(tags);
        aliases = aliases == null ? List.of() : List.copyOf(aliases);
        enabled = enabled == null ? Boolean.TRUE : enabled;
        description = ContractChecks.optionalStrippedAllowEmpty(
            description,
            "description",
            2000
        );
        sshUser = ContractChecks.optionalStrippedAllowEmpty(
            sshUser,
            "ssh_user",
            128
        );
        sshPort = sshPort == null ? Integer.valueOf(22) : sshPort;
        ContractChecks.checkRange(sshPort, "ssh_port", 1, 65535);
        sshKeyEnv = ContractChecks.optionalRaw(sshKeyEnv, "ssh_key_env", 128);
        manifestPath = ContractChecks.optionalStrippedAllowEmpty(
            manifestPath,
            "manifest_path",
            1024
        );
    }
}
