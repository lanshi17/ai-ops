package dev.lanshi.aiops.infrastructure.persistence;

import java.time.Instant;
import java.util.Map;

/**
 * Persistence snapshot of a machine inventory snapshot row.
 */
public record InventorySnapshotRecord(
    long id,
    String machineId,
    String generatedAt,
    boolean ok,
    Map<String, Object> counts,
    Map<String, Object> policyCategories,
    String uploadedBy,
    Instant receivedAt,
    Map<String, Object> report,
    String reportSha256
) {}
