package dev.lanshi.aiops.infrastructure.persistence;

import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Persisted runbook, postmortem or note knowledge entry.
 */
public record KnowledgeEntryRecord(
    long id,
    String entryId,
    String kind,
    String title,
    String service,
    String alertName,
    String action,
    String summary,
    Map<String, Object> content,
    String status,
    String sourceIncidentId,
    String createdBy,
    String approvedBy,
    Instant createdAt,
    Instant updatedAt
) {

    public KnowledgeEntryRecord {
        content = content == null
            ? Map.of()
            : Collections.unmodifiableMap(
                new LinkedHashMap<>(content)
            );
    }
}
