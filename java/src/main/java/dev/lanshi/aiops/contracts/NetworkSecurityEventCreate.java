package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;
import dev.lanshi.aiops.domain.network.IpAddresses;
import java.time.Instant;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Request model for manually recording a network security event.
 */
public record NetworkSecurityEventCreate(
    @JsonProperty("sensor") String sensor,
    @JsonProperty("event_type") String eventType,
    @JsonProperty("severity") String severity,
    @JsonProperty("src_ip") String srcIp,
    @JsonProperty("dst_ip") String dstIp,
    @JsonProperty("dst_port") Integer dstPort,
    @JsonProperty("protocol") String protocol,
    @JsonProperty("action") String action,
    @JsonProperty("machine_id") String machineId,
    @JsonProperty("target") String target,
    @JsonProperty("rule_id") String ruleId,
    @JsonProperty("occurred_at") Instant occurredAt,
    @JsonProperty("details") Map<String, Object> details,
    @JsonProperty("external_id") String externalId,
    @JsonProperty("create_incident") Boolean createIncident
) {

    private static final Pattern SENSOR_PATTERN = Pattern.compile(
        "[a-z0-9][a-z0-9_.:-]{0,63}"
    );
    private static final Pattern PROTOCOL_PATTERN = Pattern.compile(
        "[a-z0-9][a-z0-9_+.-]{0,15}"
    );
    private static final Pattern MACHINE_ID_PATTERN = Pattern.compile(
        "[a-z0-9][a-z0-9_.-]{0,63}"
    );
    private static final Set<String> ACTIONS = Set.of(
        "detected",
        "blocked",
        "allowed",
        "unknown"
    );

    public NetworkSecurityEventCreate {
        sensor = ContractChecks.requiredTrimmed(sensor, "sensor", 64).toLowerCase();
        if (!SENSOR_PATTERN.matcher(sensor).matches()) {
            throw new ValidationException(
                "sensor",
                "sensor has invalid format",
                "value_error"
            );
        }
        eventType = ContractChecks.requiredTrimmed(eventType, "event_type", 128);
        severity = ContractChecks.severity(severity);
        srcIp = normalizeIp(srcIp, "src_ip");
        dstIp = normalizeIp(dstIp, "dst_ip");
        ContractChecks.checkRange(dstPort, "dst_port", 1, 65535);
        protocol = normalizeProtocol(protocol);
        var cleanedAction = action == null ? "detected" : action;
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
        machineId = normalizeMachineId(machineId);
        target = ContractChecks.optionalTrimmedOrNull(target, "target", 256);
        ruleId = ContractChecks.optionalTrimmedOrNull(ruleId, "rule_id", 128);
        details = ContractChecks.jsonMap(
            details,
            "details",
            16384,
            "details must not exceed 16 KiB"
        );
        externalId = ContractChecks.optionalTrimmedOrNull(
            externalId,
            "external_id",
            128
        );
        createIncident = createIncident == null ? Boolean.TRUE : createIncident;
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
                field + " must be a valid IP address",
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

    private static String normalizeMachineId(String value) {
        if (value == null) {
            return null;
        }
        ContractChecks.checkMaxLength(value, "machine_id", 64);
        var text = value.strip().toLowerCase();
        if (text.isEmpty()) {
            return null;
        }
        if (!MACHINE_ID_PATTERN.matcher(text).matches()) {
            throw new ValidationException(
                "machine_id",
                "machine_id has invalid format",
                "value_error"
            );
        }
        return text;
    }
}
