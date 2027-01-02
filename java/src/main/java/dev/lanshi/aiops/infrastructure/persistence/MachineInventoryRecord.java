package dev.lanshi.aiops.infrastructure.persistence;

import java.time.Instant;
import java.util.Map;

/**
 * Persistence snapshot of the latest machine inventory row.
 */
public record MachineInventoryRecord(
    String machineId,
    int schemaVersion,
    String generatedAt,
    boolean ok,
    Map<String, Object> counts,
    Map<String, Object> policyCategories,
    String policy,
    int policyRuleCount,
    Map<String, Object> report,
    String uploadedBy,
    Instant receivedAt
) {}
