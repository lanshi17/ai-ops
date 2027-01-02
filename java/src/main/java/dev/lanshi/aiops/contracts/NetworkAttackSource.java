package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;
import dev.lanshi.aiops.domain.network.IpAddresses;

/**
 * Top attacking source in a daily network attack report.
 */
public record NetworkAttackSource(
    @JsonProperty("ip") String ip,
    @JsonProperty("count") Integer count
) {

    public NetworkAttackSource {
        if (ip == null) {
            throw new ValidationException("ip", "Field required", "missing");
        }
        ContractChecks.checkMaxLength(ip, "ip", 64);
        try {
            ip = IpAddresses.normalizeAddress(ip);
        } catch (IllegalArgumentException exception) {
            throw new ValidationException(
                "ip",
                "top source ip must be a valid IP address",
                "value_error"
            );
        }
        count = ContractChecks.requireRange(count, "count", 1, 1_000_000_000);
    }
}
