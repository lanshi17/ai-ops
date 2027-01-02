package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.List;

/**
 * GPU metrics in a hardware resource snapshot.
 */
public record ResourceGpuMetrics(
    @JsonProperty("available") Boolean available,
    @JsonProperty("count") Integer count,
    @JsonProperty("devices") List<ResourceGpuDevice> devices
) {

    public ResourceGpuMetrics {
        available = available == null ? Boolean.FALSE : available;
        count = count == null ? Integer.valueOf(0) : count;
        ContractChecks.checkRange(count, "count", 0, 16);
        devices = devices == null ? List.of() : List.copyOf(devices);
        if (devices.size() > 16) {
            throw new ValidationException(
                "devices",
                "List should have at most 16 items",
                "too_long"
            );
        }
    }
}
