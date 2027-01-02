package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;
import dev.lanshi.aiops.domain.network.IpAddresses;
import java.time.Instant;

/**
 * Request model for proposing a network block rule.
 */
public record NetworkBlockRuleCreate(
    @JsonProperty("indicator") String indicator,
    @JsonProperty("reason") String reason,
    @JsonProperty("expires_at") Instant expiresAt,
    @JsonProperty("source_event_id") String sourceEventId
) {

    public NetworkBlockRuleCreate {
        if (indicator == null) {
            throw new ValidationException("indicator", "Field required", "missing");
        }
        ContractChecks.checkMaxLength(indicator, "indicator", 64);
        var text = ContractChecks.requiredTrimmed(
            indicator,
            "indicator",
            Integer.MAX_VALUE
        );
        String canonical;
        try {
            canonical = text.contains("/")
                ? IpAddresses.normalizeCidr(text)
                : IpAddresses.normalizeAddress(text);
        } catch (IllegalArgumentException exception) {
            throw new ValidationException(
                "indicator",
                "indicator must be a valid IPv4/IPv6 address or CIDR",
                "value_error"
            );
        }
        if (canonical.length() > 64) {
            throw new ValidationException(
                "indicator",
                "indicator is too long",
                "value_error"
            );
        }
        indicator = canonical;
        reason = ContractChecks.requiredTrimmed(reason, "reason", 500);
        sourceEventId = ContractChecks.optionalTrimmedOrNull(
            sourceEventId,
            "source_event_id",
            80
        );
    }
}
