package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.regex.Pattern;

/**
 * One network interface in a hardware resource snapshot.
 */
public record ResourceNetworkInterface(
    @JsonProperty("name") String name,
    @JsonProperty("rx_bytes") Long rxBytes,
    @JsonProperty("tx_bytes") Long txBytes,
    @JsonProperty("rx_packets") Long rxPackets,
    @JsonProperty("tx_packets") Long txPackets,
    @JsonProperty("rx_errors") Long rxErrors,
    @JsonProperty("tx_errors") Long txErrors
) {

    private static final Pattern NAME_PATTERN = Pattern.compile(
        "[A-Za-z0-9_.:@-]{1,64}"
    );

    public ResourceNetworkInterface {
        if (name == null) {
            throw new ValidationException("name", "Field required", "missing");
        }
        ContractChecks.checkMaxLength(name, "name", 64);
        var text = name.strip();
        if (!NAME_PATTERN.matcher(text).matches()) {
            throw new ValidationException(
                "name",
                "network interface name has invalid format",
                "value_error"
            );
        }
        name = text;
        rxBytes = ContractChecks.requireNonNegative(rxBytes, "rx_bytes");
        txBytes = ContractChecks.requireNonNegative(txBytes, "tx_bytes");
        rxPackets = ContractChecks.nonNegative(rxPackets, "rx_packets");
        txPackets = ContractChecks.nonNegative(txPackets, "tx_packets");
        rxErrors = ContractChecks.nonNegative(rxErrors, "rx_errors");
        txErrors = ContractChecks.nonNegative(txErrors, "tx_errors");
    }
}
