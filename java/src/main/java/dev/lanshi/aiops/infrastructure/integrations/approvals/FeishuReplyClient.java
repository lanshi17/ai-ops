package dev.lanshi.aiops.infrastructure.integrations.approvals;

/**
 * Minimal Feishu thread reply port used by inbound event handlers.
 */
public interface FeishuReplyClient extends AutoCloseable {

    String replyText(String messageId, String text);

    @Override
    default void close() {
        // Stateless test clients need no cleanup.
    }
}
