package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;
import dev.lanshi.aiops.domain.network.IpAddresses;
import java.time.Instant;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Aggregated network event collected by a monitoring agent.
 */
public record CollectedNetworkEvent(
    @JsonProperty("external_id") String externalId,
    @JsonProperty("sensor") String sensor,
    @JsonProperty("event_type") String eventType,
    @JsonProperty("severity") String severity,
    @JsonProperty("action") String action,
    @JsonProperty("src_ip") String srcIp,
    @JsonProperty("dst_ip") String dstIp,
    @JsonProperty("dst_port") Integer dstPort,
    @JsonProperty("protocol") String protocol,
    @JsonProperty("occurred_at") Instant occurredAt,
    @JsonProperty("occurrences") Integer occurrences,
    @JsonProperty("details") Map<String, Object> details
) {

    private static final Pattern SENSOR_PATTERN = Pattern.compile(
        "[a-z0-9][a-z0-9_.:-]{0,63}"
    );
    private static final Pattern PROTOCOL_PATTERN = Pattern.compile(
        "[a-z0-9][a-z0-9_+.-]{0,15}"
    );
    private static final Set<String> ACTIONS = Set.of(
        "detected",
        "blocked",
        "allowed",
        "unknown"
    );

    public CollectedNetworkEvent {
        externalId = ContractChecks.requiredTrimmed(
            externalId,
            "external_id",
            128
        );
        sensor = ContractChecks.requiredTrimmed(sensor, "sensor", 64).toLowerCase();
        if (!SENSOR_PATTERN.matcher(sensor).matches()) {
            throw new ValidationException(
                "sensor",
                "sensor has invalid format",
                "value_error"
            );
        }
        eventType = ContractChecks.requiredTrimmed(
            eventType,
            "event_type",
            128
        );
        severity = ContractChecks.severity(severity);
        var cleanedAction = action == null ? "blocked" : action;
        cleanedAction = ContractChecks.requiredTrimmed(
            cleanedAction,
            "action",
            32
        ).toLowerCase();
        if (!ACTIONS.contains(cleanedAction)) {
            throw new ValidationException(
                "action",
                "action must be one of detected, blocked, allowed, unknown",
                "value_error"
            );
        }
        action = cleanedAction;
        srcIp = normalizeIp(srcIp, "src_ip");
        dstIp = normalizeIp(dstIp, "dst_ip");
        ContractChecks.checkRange(dstPort, "dst_port", 1, 65535);
        protocol = normalizeProtocol(protocol);
        if (occurredAt == null) {
            throw new ValidationException(
                "occurred_at",
                "Field required",
                "missing"
            );
        }
        occurrences = occurrences == null ? Integer.valueOf(1) : occurrences;
        ContractChecks.checkRange(
            occurrences,
            "occurrences",
            1,
            1_000_000
        );
        details = ContractChecks.copyMapOrNull(details);
        if (details == null) {
            details = Map.of();
        }
    }

    private static String normalizeIp(String value, String field) {
        if (value == null) {
            return null;
        }
        ContractChecks.checkMaxLength(value, field, 64);
        var text = value.strip();
        if (text.isEmpty()) {
            return null;
        }
        try {
            return IpAddresses.normalizeAddress(text);
        } catch (IllegalArgumentException exception) {
            throw new ValidationException(
                field,
                "ip fields must be valid IP addresses",
                "value_error"
            );
        }
    }

    private static String normalizeProtocol(String value) {
        if (value == null) {
            return null;
        }
        ContractChecks.checkMaxLength(value, "protocol", 16);
        var text = value.strip().toLowerCase();
        if (text.isEmpty()) {
            return null;
        }
        if (!PROTOCOL_PATTERN.matcher(text).matches()) {
            throw new ValidationException(
                "protocol",
                "protocol has invalid format",
                "value_error"
            );
        }
        return text;
    }
}
