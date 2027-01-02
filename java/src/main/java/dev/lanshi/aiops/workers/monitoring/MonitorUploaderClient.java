package dev.lanshi.aiops.workers.monitoring;

import dev.lanshi.aiops.infrastructure.integrations.approvals.ApprovalHttpTransport;
import dev.lanshi.aiops.infrastructure.integrations.approvals.ApprovalHttpTransportException;
import dev.lanshi.aiops.infrastructure.integrations.approvals.JdkApprovalHttpTransport;
import dev.lanshi.aiops.infrastructure.integrations.approvals.NotificationTemplates;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import dev.lanshi.aiops.infrastructure.security.Redactor;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import tools.jackson.databind.json.JsonMapper;

/**
 * Thin HTTP uploader for machine resource snapshots and network attack reports.
 */
public final class MonitorUploaderClient
    implements MonitoringCollector.MonitorUpload {

    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );
    private final ApprovalHttpTransport transport;

    public MonitorUploaderClient() {
        this(new JdkApprovalHttpTransport());
    }

    public MonitorUploaderClient(ApprovalHttpTransport transport) {
        this.transport = transport;
    }

    @Override
    public Map<String, Object> upload(
        String apiUrl,
        String path,
        Map<String, Object> payload,
        String token,
        double timeout
    ) {
        if (token == null || token.isEmpty()) {
            throw new MonitorConfigException("API token is empty");
        }
        if (!Double.isFinite(timeout) || timeout <= 0) {
            throw new MonitorConfigException(
                "timeout must be positive"
            );
        }
        var base = apiUrl == null ? "" : apiUrl;
        while (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        var headers = new LinkedHashMap<String, String>();
        headers.put("Accept", "application/json");
        headers.put("Content-Type", "application/json");
        headers.put("Authorization", "Bearer " + token);
        ApprovalHttpTransport.Response response;
        try {
            response = transport.send(
                new ApprovalHttpTransport.Request(
                    "POST",
                    URI.create(base + path),
                    headers,
                    CODEC.write(payload),
                    Duration.ofNanos(
                        Math.max(
                            1L,
                            (long) Math.ceil(
                                timeout * 1_000_000_000.0
                            )
                        )
                    )
                )
            );
        } catch (ApprovalHttpTransportException exception) {
            throw new MonitorConfigException(
                "upload request failed: "
                    + exception.getClass().getSimpleName(),
                exception
            );
        } catch (RuntimeException exception) {
            throw new MonitorConfigException(
                "upload request failed: "
                    + exception.getClass().getSimpleName(),
                exception
            );
        }
        var text = new String(
            response.body() == null
                ? new byte[0]
                : response.body(),
            StandardCharsets.UTF_8
        );
        Map<String, Object> body = null;
        try {
            body = CODEC.readMap(text);
        } catch (RuntimeException ignored) {
            // Non-JSON bodies use the stable fallback errors below.
        }
        if (response.statusCode() >= 400) {
            var code = "HTTP_ERROR";
            var message = "HTTP " + response.statusCode();
            if (body != null) {
                code = NotificationTemplates.firstTruthy(
                    body.get("code"),
                    code
                ).toString();
                message = NotificationTemplates.firstTruthy(
                    body.get("message"),
                    message
                ).toString();
            }
            var safe = Redactor.redactText(message, 300)
                .replace(token, "[REDACTED]");
            throw new MonitorConfigException(code + ": " + safe);
        }
        if (body == null) {
            throw new MonitorConfigException(
                "upload response must be a JSON object"
            );
        }
        return body;
    }
}
