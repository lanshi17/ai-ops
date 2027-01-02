package dev.lanshi.aiops.infrastructure.persistence;

import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Persisted change event used for incident-to-change correlation.
 */
public record ChangeRecordRecord(
    long id,
    String changeId,
    String source,
    String machineId,
    String service,
    String summary,
    Map<String, Object> details,
    String externalId,
    Instant changedAt,
    String createdBy,
    Instant createdAt
) {

    public ChangeRecordRecord {
        details = details == null
            ? Map.of()
            : Collections.unmodifiableMap(
                new LinkedHashMap<>(details)
            );
    }
}
