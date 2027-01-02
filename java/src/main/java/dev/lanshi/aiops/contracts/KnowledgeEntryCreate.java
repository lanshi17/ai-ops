package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.Map;
import java.util.Set;

/**
 * Request model for creating a knowledge entry.
 */
public record KnowledgeEntryCreate(
    @JsonProperty("kind") String kind,
    @JsonProperty("title") String title,
    @JsonProperty("service") String service,
    @JsonProperty("alert_name") String alertName,
    @JsonProperty("action") String action,
    @JsonProperty("summary") String summary,
    @JsonProperty("content") Map<String, Object> content
) {

    private static final Set<String> KINDS = Set.of("runbook", "postmortem", "note");

    public KnowledgeEntryCreate {
        kind = ContractChecks.literal(
            kind,
            "kind",
            KINDS,
            "runbook",
            "Input should be 'runbook', 'postmortem' or 'note'"
        );
        title = ContractChecks.requiredTrimmed(title, "title", 256);
        service = ContractChecks.optionalTrimmedOrNull(service, "service", 256);
        alertName = ContractChecks.optionalTrimmedOrNull(
            alertName,
            "alert_name",
            128
        );
        action = ContractChecks.optionalTrimmedOrNull(action, "action", 128);
        summary = summary == null ? "" : summary;
        ContractChecks.checkMaxLength(summary, "summary", 2000);
        content = ContractChecks.jsonMap(
            content,
            "content",
            65536,
            "content must not exceed 64 KiB"
        );
    }
}
