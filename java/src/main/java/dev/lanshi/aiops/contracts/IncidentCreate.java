package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.time.Instant;
import java.util.Map;

/**
 * Request model for creating an incident (contract v1).
 */
public record IncidentCreate(
    @JsonProperty("source") String source,
    @JsonProperty("service") String service,
    @JsonProperty("target") String target,
    @JsonProperty("severity") String severity,
    @JsonProperty("fingerprint") String fingerprint,
    @JsonProperty("machine_id") String machineId,
    @JsonProperty("alert") Map<String, Object> alert,
    @JsonProperty("occurred_at") Instant occurredAt
) {

    public IncidentCreate {
        source = ContractChecks.source(source);
        service = ContractChecks.requiredTrimmed(service, "service", 256);
        target = ContractChecks.requiredTrimmed(target, "target", 256);
        severity = ContractChecks.severity(severity);
        fingerprint = ContractChecks.requiredTrimmed(fingerprint, "fingerprint", 256);
        machineId = ContractChecks.machineIdOptional(machineId);
        alert = ContractChecks.jsonMap(
            alert,
            "alert",
            65536,
            "alert payload must not exceed 64 KiB"
        );
    }
}
