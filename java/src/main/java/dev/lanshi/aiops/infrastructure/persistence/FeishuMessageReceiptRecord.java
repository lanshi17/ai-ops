package dev.lanshi.aiops.infrastructure.persistence;

import java.time.Instant;

/**
 * Persisted inbound Feishu message receipt binding a message to an incident.
 */
public record FeishuMessageReceiptRecord(
    String messageId,
    String eventId,
    String chatId,
    String senderOpenId,
    String incidentId,
    Instant createdAt
) {}
