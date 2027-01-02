package dev.lanshi.aiops.infrastructure.integrations.approvals;

import java.net.URI;
import java.time.Duration;
import java.util.Map;

/**
 * Thin HTTP transport port shared by notification-hub and Feishu adapters.
 */
public interface ApprovalHttpTransport extends AutoCloseable {

    record Request(
        String method,
        URI uri,
        Map<String, String> headers,
        String body,
        Duration timeout
    ) {}

    record Response(int statusCode, byte[] body) {}

    Response send(Request request);

    @Override
    default void close() {
        // Stateless transports need no cleanup.
    }
}
