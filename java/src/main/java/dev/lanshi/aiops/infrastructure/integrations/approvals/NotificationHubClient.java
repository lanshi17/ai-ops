package dev.lanshi.aiops.infrastructure.integrations.approvals;

import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import dev.lanshi.aiops.infrastructure.security.Redactor;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import tools.jackson.databind.json.JsonMapper;

/**
 * Thin notification-hub HTTP adapter with stable timeout/upstream/delivery
 * error classification.
 */
public final class NotificationHubClient implements AutoCloseable {

    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );

    private final String baseUrl;
    private final String token;
    private final double timeoutSeconds;
    private final ApprovalHttpTransport transport;

    public NotificationHubClient(String baseUrl, String token) {
        this(baseUrl, token, 10.0, new JdkApprovalHttpTransport());
    }

    public NotificationHubClient(
        String baseUrl,
        String token,
        double timeoutSeconds,
        ApprovalHttpTransport transport
    ) {
        this.baseUrl = DashboardLinks.stripTrailingSlash(baseUrl);
        this.token = token;
        this.timeoutSeconds = timeoutSeconds;
        this.transport = transport;
    }

    @Override
    public void close() {
        transport.close();
    }

    public Map<String, Object> send(Map<String, Object> payload) {
        if (token == null || token.isEmpty()) {
            throw new NotificationError(
                "NOTIFICATION_NOT_CONFIGURED",
                "Notification-hub token is not configured"
            );
        }
        var headers = new LinkedHashMap<String, String>();
        headers.put("Authorization", "Bearer " + token);
        headers.put("Content-Type", "application/json");
        headers.put(
            "User-Agent",
            "unified-aiops-notification-adapter/0.1"
        );
        ApprovalHttpTransport.Response response;
        try {
            response = transport.send(
                new ApprovalHttpTransport.Request(
                    "POST",
                    URI.create(baseUrl + "/notify"),
                    headers,
                    CODEC.write(payload),
                    Duration.ofNanos(
                        Math.max(
                            1L,
                            (long) Math.ceil(
                                timeoutSeconds * 1_000_000_000.0
                            )
                        )
                    )
                )
            );
        } catch (ApprovalHttpTransportException exception) {
            if (exception.timeout()) {
                throw new NotificationError(
                    "NOTIFICATION_TIMEOUT",
                    "notification-hub request timed out"
                );
            }
            throw new NotificationError(
                "NOTIFICATION_UPSTREAM_ERROR",
                "notification-hub request failed"
            );
        } catch (RuntimeException exception) {
            throw new NotificationError(
                "NOTIFICATION_UPSTREAM_ERROR",
                "notification-hub request failed"
            );
        }
        var text = new String(
            response.body() == null
                ? new byte[0]
                : response.body(),
            StandardCharsets.UTF_8
        );
        Map<String, Object> body;
        try {
            body = CODEC.readMap(text);
            if (body == null) {
                throw new IllegalArgumentException("empty body");
            }
        } catch (RuntimeException exception) {
            throw new NotificationError(
                "NOTIFICATION_UPSTREAM_ERROR",
                "notification-hub returned non-JSON"
            );
        }
        if (
            response.statusCode() >= 400
                || !NotificationTemplates.isTruthy(body.get("delivered"))
        ) {
            var detail = NotificationTemplates.firstTruthy(
                body.get("error"),
                "notification delivery failed"
            );
            throw new NotificationError(
                "NOTIFICATION_FAILED",
                Redactor.redactText(
                    NotificationTemplates.stringOrEmpty(detail),
                    300
                ),
                response.statusCode()
            );
        }
        return body;
    }
}
