package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;

/**
 * Request model for creating a batch rollout.
 */
public record BatchRolloutCreate(
    @JsonProperty("name") String name,
    @JsonProperty("action") String action,
    @JsonProperty("targets") List<String> targets,
    @JsonProperty("params") Map<String, Object> params,
    @JsonProperty("batch_size") Integer batchSize,
    @JsonProperty("canary") Boolean canary
) {

    public BatchRolloutCreate {
        name = ContractChecks.requiredTrimmed(name, "name", 256);
        action = ContractChecks.requiredTrimmed(action, "action", 128);
        if (targets == null) {
            throw new ValidationException("targets", "Field required", "missing");
        }
        if (targets.size() > 128) {
            throw new ValidationException(
                "targets",
                "List should have at most 128 items",
                "too_long"
            );
        }
        var cleaned = new LinkedHashSet<String>();
        for (var item : targets) {
            var text = ContractChecks.requiredTrimmed(
                String.valueOf(item),
                "targets",
                Integer.MAX_VALUE
            );
            cleaned.add(text);
        }
        if (cleaned.isEmpty()) {
            throw new ValidationException(
                "targets",
                "Value error, targets must not be empty",
                "value_error"
            );
        }
        targets = List.copyOf(new ArrayList<>(cleaned));
        params = ContractChecks.jsonMap(
            params,
            "params",
            65536,
            "params must not exceed 64 KiB"
        );
        batchSize = batchSize == null ? Integer.valueOf(1) : batchSize;
        ContractChecks.checkRange(batchSize, "batch_size", 1, 128);
        canary = canary == null ? Boolean.TRUE : canary;
    }
}
