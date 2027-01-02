package dev.lanshi.aiops.infrastructure.persistence;

import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;

/**
 * Persistence snapshot of a daily network attack statistic row.
 */
public record NetworkAttackDailyStatRecord(
    long id,
    String machineId,
    LocalDate day,
    int attempts,
    int blocked,
    int uniqueSources,
    int uniqueBlockedSources,
    List<Map<String, Object>> topSources,
    List<String> sourceIps,
    Map<String, Object> byType,
    Map<String, Object> bySensor,
    Map<String, Object> byAction,
    String source,
    String collectedBy,
    Instant collectedAt,
    Instant updatedAt
) {}
