package dev.lanshi.aiops.infrastructure.persistence;

import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Persisted callback decision and replay result.
 */
public record CallbackDeliveryRecord(
    long id,
    String actionId,
    String decision,
    String incidentId,
    String requestHash,
    Map<String, Object> resultJson,
    Instant createdAt,
    Instant processedAt
) {

    public CallbackDeliveryRecord {
        resultJson = resultJson == null
            ? Map.of()
            : Collections.unmodifiableMap(
                new LinkedHashMap<>(resultJson)
            );
    }
}
