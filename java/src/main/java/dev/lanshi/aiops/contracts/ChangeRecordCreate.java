package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.time.Instant;
import java.util.Map;

/**
 * Request model for recording a change event.
 */
public record ChangeRecordCreate(
    @JsonProperty("source") String source,
    @JsonProperty("machine_id") String machineId,
    @JsonProperty("service") String service,
    @JsonProperty("summary") String summary,
    @JsonProperty("details") Map<String, Object> details,
    @JsonProperty("external_id") String externalId,
    @JsonProperty("changed_at") Instant changedAt
) {

    public ChangeRecordCreate {
        source = ContractChecks.requiredTrimmed(
            source == null ? "platform" : source,
            "source",
            64
        );
        machineId = ContractChecks.optionalTrimmedOrNull(
            machineId,
            "machine_id",
            64
        );
        service = ContractChecks.optionalTrimmedOrNull(service, "service", 256);
        summary = ContractChecks.requiredTrimmed(summary, "summary", 500);
        details = ContractChecks.copyMapOrNull(details);
        if (details == null) {
            details = Map.of();
        }
        externalId = ContractChecks.optionalTrimmedOrNull(
            externalId,
            "external_id",
            128
        );
    }
}
