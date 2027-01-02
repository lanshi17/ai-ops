package dev.lanshi.aiops.workers.machine;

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
import java.util.regex.Pattern;
import tools.jackson.databind.json.JsonMapper;

/**
 * Lightweight machine heartbeat HTTP client with stable error classification.
 */
public final class MachineHeartbeatClient implements HeartbeatSender {

    public static final Pattern MACHINE_ID_PATTERN = Pattern.compile(
        "^[a-z0-9][a-z0-9_.-]{0,63}$"
    );
    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );

    private final ApprovalHttpTransport transport;

    public MachineHeartbeatClient() {
        this(new JdkApprovalHttpTransport());
    }

    public MachineHeartbeatClient(ApprovalHttpTransport transport) {
        this.transport = transport;
    }

    @Override
    public Map<String, Object> send(
        String machineId,
        String apiUrl,
        String token,
        double timeout
    ) {
        if (
            machineId == null
                || !MACHINE_ID_PATTERN.matcher(machineId).matches()
        ) {
            throw new MachineReportException(
                "machine_id must match ^[a-z0-9][a-z0-9_.-]{0,63}$"
            );
        }
        if (token == null || token.isEmpty()) {
            throw new MachineReportException("API token is empty");
        }
        if (!Double.isFinite(timeout) || timeout <= 0) {
            throw new MachineReportException(
                "timeout must be positive"
            );
        }
        var base = apiUrl == null ? "" : apiUrl;
        while (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        var url = base
            + "/api/v1/machines/"
            + machineId
            + "/heartbeat";
        var headers = new LinkedHashMap<String, String>();
        headers.put("Accept", "application/json");
        headers.put("Authorization", "Bearer " + token);
        ApprovalHttpTransport.Response response;
        try {
            response = transport.send(
                new ApprovalHttpTransport.Request(
                    "POST",
                    URI.create(url),
                    headers,
                    "",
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
            throw new MachineReportException(
                "heartbeat request failed: "
                    + exception.getClass().getSimpleName(),
                exception
            );
        } catch (RuntimeException exception) {
            throw new MachineReportException(
                "heartbeat request failed: "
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
        if (response.statusCode() >= 400) {
            var code = "HTTP_ERROR";
            var message = "HTTP " + response.statusCode();
            Map<String, Object> body = null;
            try {
                body = CODEC.readMap(text);
            } catch (RuntimeException ignored) {
                // Non-JSON error bodies use the stable HTTP fallback.
            }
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
            var safeMessage = Redactor.redactText(message, 300)
                .replace(token, "[REDACTED]");
            throw new MachineUploadException(
                code,
                safeMessage,
                response.statusCode()
            );
        }
        Object parsed;
        try {
            parsed = CODEC.parse(text);
        } catch (RuntimeException exception) {
            throw new MachineUploadException(
                "INVALID_RESPONSE",
                "heartbeat response was not valid JSON",
                response.statusCode()
            );
        }
        if (!(parsed instanceof Map<?, ?> body)) {
            throw new MachineUploadException(
                "INVALID_RESPONSE",
                "heartbeat response must be a JSON object",
                response.statusCode()
            );
        }
        var result = new LinkedHashMap<String, Object>();
        body.forEach((key, value) ->
            result.put(String.valueOf(key), value)
        );
        return result;
    }
}
