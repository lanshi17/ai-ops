package dev.lanshi.aiops.infrastructure.integrations.approvals;

import java.util.Map;

/**
 * Verified and decrypted Feishu event envelope.
 */
public record FeishuEvent(
    String kind,
    String eventId,
    String eventType,
    Map<String, Object> event,
    String challenge
) {

    public FeishuEvent {
        event = event == null ? Map.of() : event;
    }
}
