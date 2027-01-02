package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Request model for uploading a daily network attack report.
 */
public record NetworkAttackReportCreate(
    @JsonProperty("schema_version") Integer schemaVersion,
    @JsonProperty("collected_at") Instant collectedAt,
    @JsonProperty("source") String source,
    @JsonProperty("window_days") Integer windowDays,
    @JsonProperty("daily") List<NetworkAttackDailyCreate> daily,
    @JsonProperty("events") List<CollectedNetworkEvent> events
) {

    private static final Pattern SOURCE_PATTERN = Pattern.compile(
        "[a-z][a-z0-9_.-]{0,31}"
    );

    public NetworkAttackReportCreate {
        schemaVersion = ContractChecks.literalOne(schemaVersion, "schema_version");
        if (collectedAt == null) {
            throw new ValidationException(
                "collected_at",
                "Field required",
                "missing"
            );
        }
        source = source == null ? "ssh" : source;
        ContractChecks.checkMaxLength(source, "source", 32);
        source = source.strip().toLowerCase();
        if (!SOURCE_PATTERN.matcher(source).matches()) {
            throw new ValidationException(
                "source",
                "source has invalid format",
                "value_error"
            );
        }
        windowDays = windowDays == null ? Integer.valueOf(7) : windowDays;
        ContractChecks.checkRange(windowDays, "window_days", 1, 14);
        daily = daily == null ? List.of() : List.copyOf(daily);
        if (daily.size() > 14) {
            throw new ValidationException(
                "daily",
                "List should have at most 14 items",
                "too_long"
            );
        }
        events = events == null ? List.of() : List.copyOf(events);
        if (events.size() > 100) {
            throw new ValidationException(
                "events",
                "List should have at most 100 items",
                "too_long"
            );
        }
        var days = new HashSet<java.time.LocalDate>();
        for (var item : daily) {
            if (!days.add(item.day())) {
                throw new ValidationException(
                    "daily",
                    "Value error, daily entries must have unique days",
                    "value_error"
                );
            }
        }
        if (daily.size() > windowDays) {
            throw new ValidationException(
                "daily",
                "Value error, daily entries exceed window_days",
                "value_error"
            );
        }
    }
}
