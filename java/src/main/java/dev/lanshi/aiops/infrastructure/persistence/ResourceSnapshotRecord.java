package dev.lanshi.aiops.infrastructure.persistence;

import java.time.Instant;
import java.util.Map;

/**
 * Persistence snapshot of a machine hardware resource report.
 */
public record ResourceSnapshotRecord(
    long id,
    String machineId,
    Instant collectedAt,
    Instant receivedAt,
    String source,
    String collectedBy,
    String hostname,
    String os,
    String kernel,
    Double cpuUsagePercent,
    Integer cpuCores,
    Double cpuLoad1,
    Double cpuLoad5,
    Double cpuLoad15,
    Long memoryTotalBytes,
    Long memoryUsedBytes,
    Double memoryUsagePercent,
    Long swapTotalBytes,
    Long swapUsedBytes,
    Long diskTotalBytes,
    Long diskUsedBytes,
    Double diskUsagePercent,
    int gpuCount,
    Double gpuAvgUtilizationPercent,
    Double gpuAvgMemoryUsagePercent,
    Long networkRxBytes,
    Long networkTxBytes,
    Double uptimeSeconds,
    Map<String, Object> metrics,
    Instant createdAt
) {}
