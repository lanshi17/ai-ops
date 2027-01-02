package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;

/**
 * Daily aggregated network attack counters.
 */
public record NetworkAttackDailyCreate(
    @JsonProperty("day") LocalDate day,
    @JsonProperty("attempts") Integer attempts,
    @JsonProperty("blocked") Integer blocked,
    @JsonProperty("unique_sources") Integer uniqueSources,
    @JsonProperty("unique_blocked_sources") Integer uniqueBlockedSources,
    @JsonProperty("top_sources") List<NetworkAttackSource> topSources,
    @JsonProperty("source_ips") List<String> sourceIps,
    @JsonProperty("by_type") Map<String, Integer> byType,
    @JsonProperty("by_sensor") Map<String, Integer> bySensor,
    @JsonProperty("by_action") Map<String, Integer> byAction,
    @JsonProperty("first_seen_at") Instant firstSeenAt,
    @JsonProperty("last_seen_at") Instant lastSeenAt
) {

    public NetworkAttackDailyCreate {
        if (day == null) {
            throw new ValidationException("day", "Field required", "missing");
        }
        attempts = attempts == null ? Integer.valueOf(0) : attempts;
        blocked = blocked == null ? Integer.valueOf(0) : blocked;
        uniqueSources = uniqueSources == null ? Integer.valueOf(0) : uniqueSources;
        ContractChecks.checkRange(attempts, "attempts", 0, 1_000_000_000);
        ContractChecks.checkRange(blocked, "blocked", 0, 1_000_000_000);
        ContractChecks.checkRange(
            uniqueSources,
            "unique_sources",
            0,
            1_000_000_000
        );
        ContractChecks.checkRange(
            uniqueBlockedSources,
            "unique_blocked_sources",
            0,
            1_000_000_000
        );
        topSources = topSources == null ? List.of() : List.copyOf(topSources);
        if (topSources.size() > 10) {
            throw new ValidationException(
                "top_sources",
                "List should have at most 10 items",
                "too_long"
            );
        }
        sourceIps = ContractChecks.sourceIps(sourceIps);
        byType = ContractChecks.countMap(byType, "by_type");
        bySensor = ContractChecks.countMap(bySensor, "by_sensor");
        byAction = ContractChecks.countMap(byAction, "by_action");
        if (blocked > attempts) {
            throw new ValidationException(
                "blocked",
                "Value error, blocked must not exceed attempts",
                "value_error"
            );
        }
        uniqueBlockedSources = uniqueBlockedSources == null
            ? uniqueSources
            : uniqueBlockedSources;
        if (uniqueBlockedSources > uniqueSources) {
            throw new ValidationException(
                "unique_blocked_sources",
                "Value error, unique_blocked_sources must not exceed unique_sources",
                "value_error"
            );
        }
        if (sourceIps.size() > uniqueSources) {
            throw new ValidationException(
                "source_ips",
                "Value error, source_ips must not exceed unique_sources",
                "value_error"
            );
        }
        if (firstSeenAt != null
            && lastSeenAt != null
            && lastSeenAt.isBefore(firstSeenAt)) {
            throw new ValidationException(
                "last_seen_at",
                "Value error, last_seen_at must not be before first_seen_at",
                "value_error"
            );
        }
    }
}
