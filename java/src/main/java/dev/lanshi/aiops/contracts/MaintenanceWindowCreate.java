package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.time.Instant;

/**
 * Request model for creating a maintenance window.
 */
public record MaintenanceWindowCreate(
    @JsonProperty("name") String name,
    @JsonProperty("machine_id") String machineId,
    @JsonProperty("service") String service,
    @JsonProperty("alert_name") String alertName,
    @JsonProperty("starts_at") Instant startsAt,
    @JsonProperty("ends_at") Instant endsAt,
    @JsonProperty("reason") String reason,
    @JsonProperty("active") Boolean active
) {

    public MaintenanceWindowCreate {
        name = ContractChecks.requiredTrimmed(name, "name", 256);
        machineId = ContractChecks.optionalTrimmedOrNull(
            machineId,
            "machine_id",
            64
        );
        service = ContractChecks.optionalTrimmedOrNull(service, "service", 256);
        alertName = ContractChecks.optionalTrimmedOrNull(
            alertName,
            "alert_name",
            128
        );
        if (startsAt == null) {
            throw new ValidationException("starts_at", "Field required", "missing");
        }
        if (endsAt == null) {
            throw new ValidationException("ends_at", "Field required", "missing");
        }
        if (!endsAt.isAfter(startsAt)) {
            throw new ValidationException(
                "ends_at",
                "Value error, ends_at must be after starts_at",
                "value_error"
            );
        }
        if (machineId == null && service == null && alertName == null) {
            throw new ValidationException(
                "window",
                "Value error, window must match at least one of machine_id, service, alert_name",
                "value_error"
            );
        }
        reason = ContractChecks.optionalRaw(reason, "reason", 1000);
        active = active == null ? Boolean.TRUE : active;
    }
}
