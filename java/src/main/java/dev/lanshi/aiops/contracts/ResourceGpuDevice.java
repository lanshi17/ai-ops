package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * One GPU device in a hardware resource snapshot.
 */
public record ResourceGpuDevice(
    @JsonProperty("index") Integer index,
    @JsonProperty("name") String name,
    @JsonProperty("memory_total_mb") Double memoryTotalMb,
    @JsonProperty("memory_used_mb") Double memoryUsedMb,
    @JsonProperty("utilization_percent") Double utilizationPercent,
    @JsonProperty("temperature_c") Double temperatureC
) {

    public ResourceGpuDevice {
        index = ContractChecks.requireRange(index, "index", 0, 64);
        if (name == null) {
            throw new ValidationException("name", "Field required", "missing");
        }
        int length = name.codePointCount(0, name.length());
        if (length < 1 || length > 128) {
            throw new ValidationException(
                "name",
                "String should have between 1 and 128 characters",
                "string_too_long"
            );
        }
        memoryTotalMb = ContractChecks.finiteDouble(
            memoryTotalMb,
            "memory_total_mb",
            0,
            Double.MAX_VALUE
        );
        memoryUsedMb = ContractChecks.finiteDouble(
            memoryUsedMb,
            "memory_used_mb",
            0,
            Double.MAX_VALUE
        );
        utilizationPercent = ContractChecks.finiteDouble(
            utilizationPercent,
            "utilization_percent",
            0,
            100
        );
        temperatureC = ContractChecks.finiteDouble(
            temperatureC,
            "temperature_c",
            -50,
            200
        );
    }
}
