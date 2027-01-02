package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.Map;

/**
 * Request model for scheduling a recurring operation.
 */
public record ScheduledOpCreate(
    @JsonProperty("name") String name,
    @JsonProperty("cron") String cron,
    @JsonProperty("action") String action,
    @JsonProperty("target") String target,
    @JsonProperty("params") Map<String, Object> params,
    @JsonProperty("enabled") Boolean enabled
) {

    public ScheduledOpCreate {
        name = ContractChecks.requiredTrimmed(name, "name", 256);
        cron = ContractChecks.requiredTrimmedMin(cron, "cron", 5, 128);
        action = ContractChecks.requiredTrimmed(action, "action", 128);
        target = ContractChecks.requiredTrimmed(target, "target", 256);
        params = ContractChecks.jsonMap(
            params,
            "params",
            65536,
            "params must not exceed 64 KiB"
        );
        enabled = enabled == null ? Boolean.TRUE : enabled;
    }
}
