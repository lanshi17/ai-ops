package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.List;

/**
 * Network metrics in a hardware resource snapshot.
 */
public record ResourceNetworkMetrics(
    @JsonProperty("interfaces") List<ResourceNetworkInterface> interfaces,
    @JsonProperty("rx_bytes_total") Long rxBytesTotal,
    @JsonProperty("tx_bytes_total") Long txBytesTotal
) {

    public ResourceNetworkMetrics {
        interfaces = interfaces == null ? List.of() : List.copyOf(interfaces);
        if (interfaces.size() > 64) {
            throw new ValidationException(
                "interfaces",
                "List should have at most 64 items",
                "too_long"
            );
        }
        rxBytesTotal = ContractChecks.nonNegative(
            rxBytesTotal == null ? Long.valueOf(0) : rxBytesTotal,
            "rx_bytes_total"
        );
        txBytesTotal = ContractChecks.nonNegative(
            txBytesTotal == null ? Long.valueOf(0) : txBytesTotal,
            "tx_bytes_total"
        );
    }
}
