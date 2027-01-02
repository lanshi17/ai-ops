package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Disk metrics in a hardware resource snapshot.
 */
public record ResourceDiskMetrics(
    @JsonProperty("mount_point") String mountPoint,
    @JsonProperty("total_bytes") Long totalBytes,
    @JsonProperty("used_bytes") Long usedBytes,
    @JsonProperty("available_bytes") Long availableBytes,
    @JsonProperty("usage_percent") Double usagePercent
) {

    public ResourceDiskMetrics {
        mountPoint = mountPoint == null ? "/" : mountPoint;
        int length = mountPoint.codePointCount(0, mountPoint.length());
        if (length < 1 || length > 256) {
            throw new ValidationException(
                "mount_point",
                "String should have between 1 and 256 characters",
                "string_too_long"
            );
        }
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
    }
}
