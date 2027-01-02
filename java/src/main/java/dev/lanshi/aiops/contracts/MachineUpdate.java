package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.List;
import java.util.Set;

/**
 * Request model for updating a registered machine.
 */
public record MachineUpdate(
    @JsonProperty("name") String name,
    @JsonProperty("description") String description,
    @JsonProperty("enabled") Boolean enabled,
    @JsonProperty("environment") String environment,
    @JsonProperty("tags") List<String> tags,
    @JsonProperty("aliases") List<String> aliases,
    @JsonProperty("address") String address,
    @JsonProperty("transport") String transport,
    @JsonProperty("ssh_user") String sshUser,
    @JsonProperty("ssh_port") Integer sshPort,
    @JsonProperty("ssh_key_env") String sshKeyEnv,
    @JsonProperty("manifest_path") String manifestPath
) {

    private static final Set<String> TRANSPORTS = Set.of("local", "ssh");

    public MachineUpdate {
        name = ContractChecks.optionalStrippedAllowEmpty(name, "name", 128);
        description = ContractChecks.optionalStrippedAllowEmpty(
            description,
            "description",
            2000
        );
        environment = ContractChecks.optionalStrippedAllowEmpty(
            environment,
            "environment",
            64
        );
        tags = ContractChecks.copyStringListOrNull(tags);
        aliases = ContractChecks.copyStringListOrNull(aliases);
        address = ContractChecks.optionalStrippedAllowEmpty(
            address,
            "address",
            255
        );
        if (transport != null && !TRANSPORTS.contains(transport)) {
            throw new ValidationException(
                "transport",
                "Input should be 'local' or 'ssh'",
                "literal_error"
            );
        }
        sshUser = ContractChecks.optionalStrippedAllowEmpty(
            sshUser,
            "ssh_user",
            128
        );
        ContractChecks.checkRange(sshPort, "ssh_port", 1, 65535);
        sshKeyEnv = ContractChecks.optionalStrippedAllowEmpty(
            sshKeyEnv,
            "ssh_key_env",
            128
        );
        manifestPath = ContractChecks.optionalStrippedAllowEmpty(
            manifestPath,
            "manifest_path",
            1024
        );
    }
}
