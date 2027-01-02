package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * CPU metrics in a hardware resource snapshot.
 */
public record ResourceCpuMetrics(
    @JsonProperty("usage_percent") Double usagePercent,
    @JsonProperty("load_1") Double load1,
    @JsonProperty("load_5") Double load5,
    @JsonProperty("load_15") Double load15,
    @JsonProperty("cores") Integer cores
) {

    public ResourceCpuMetrics {
        usagePercent = ContractChecks.finiteDouble(
            usagePercent,
            "usage_percent",
            0,
            100
        );
        load1 = ContractChecks.finiteDouble(load1, "load_1", 0, 100000);
        load5 = ContractChecks.finiteDouble(load5, "load_5", 0, 100000);
        load15 = ContractChecks.finiteDouble(load15, "load_15", 0, 100000);
        ContractChecks.checkRange(cores, "cores", 1, 4096);
    }
}
