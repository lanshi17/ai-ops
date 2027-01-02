package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.Map;
import java.util.Set;

/**
 * Request model for creating an execution job.
 */
public record JobCreate(
    @JsonProperty("action") String action,
    @JsonProperty("target") String target,
    @JsonProperty("params") Map<String, Object> params,
    @JsonProperty("incident_id") String incidentId,
    @JsonProperty("machine_id") String machineId,
    @JsonProperty("idempotency_key") String idempotencyKey,
    @JsonProperty("risk_level") String riskLevel,
    @JsonProperty("lease_seconds") Integer leaseSeconds,
    @JsonProperty("max_attempts") Integer maxAttempts,
    @JsonProperty("requested_by") String requestedBy
) {

    private static final Set<String> RISK_LEVELS = Set.of(
        "low",
        "medium",
        "high",
        "critical"
    );

    public JobCreate {
        action = ContractChecks.requiredTrimmed(action, "action", 128);
        target = ContractChecks.requiredTrimmed(target, "target", 256);
        params = ContractChecks.jsonMap(
            params,
            "params",
            65536,
            "params must not exceed 64 KiB"
        );
        incidentId = ContractChecks.optionalTrimmed(incidentId, "incident_id", 64);
        machineId = ContractChecks.optionalTrimmed(machineId, "machine_id", 64);
        idempotencyKey = ContractChecks.optionalTrimmed(
            idempotencyKey,
            "idempotency_key",
            200
        );
        riskLevel = ContractChecks.literal(
            riskLevel,
            "risk_level",
            RISK_LEVELS,
            "medium",
            "Input should be 'low', 'medium', 'high' or 'critical'"
        );
        ContractChecks.checkRange(leaseSeconds, "lease_seconds", 10, 86400);
        ContractChecks.checkRange(maxAttempts, "max_attempts", 1, 20);
        requestedBy = ContractChecks.optionalTrimmed(
            requestedBy,
            "requested_by",
            128
        );
    }
}
