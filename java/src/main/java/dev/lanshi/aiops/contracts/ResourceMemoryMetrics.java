package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Memory metrics in a hardware resource snapshot.
 */
public record ResourceMemoryMetrics(
    @JsonProperty("total_bytes") Long totalBytes,
    @JsonProperty("used_bytes") Long usedBytes,
    @JsonProperty("available_bytes") Long availableBytes,
    @JsonProperty("usage_percent") Double usagePercent,
    @JsonProperty("swap_total_bytes") Long swapTotalBytes,
    @JsonProperty("swap_used_bytes") Long swapUsedBytes,
    @JsonProperty("swap_usage_percent") Double swapUsagePercent
) {

    public ResourceMemoryMetrics {
        totalBytes = ContractChecks.requireNonNegative(
            totalBytes,
            "total_bytes"
        );
        usedBytes = ContractChecks.requireNonNegative(usedBytes, "used_bytes");
        availableBytes = ContractChecks.nonNegative(
            availableBytes,
            "available_bytes"
        );
        usagePercent = ContractChecks.finiteDouble(
            usagePercent,
            "usage_percent",
            0,
            100
        );
        swapTotalBytes = ContractChecks.nonNegative(
            swapTotalBytes,
            "swap_total_bytes"
        );
        swapUsedBytes = ContractChecks.nonNegative(
            swapUsedBytes,
            "swap_used_bytes"
        );
        swapUsagePercent = ContractChecks.finiteDouble(
            swapUsagePercent,
            "swap_usage_percent",
            0,
            100
        );
    }
}
