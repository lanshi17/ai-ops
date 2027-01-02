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
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import tools.jackson.databind.json.JsonMapper;

/**
 * Uploads machine reports and emits actionable audit incidents.
 */
public final class MachineReportUploader {

    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );

    private final ApprovalHttpTransport transport;

    public MachineReportUploader() {
        this(new JdkApprovalHttpTransport());
    }

    public MachineReportUploader(ApprovalHttpTransport transport) {
        this.transport = transport;
    }

    public Map<String, Object> uploadReport(
        Map<String, Object> report,
        String apiUrl,
        String token,
        double timeout
    ) {
        if (token == null || token.isEmpty()) {
            throw new MachineReportException("API token is empty");
        }
        validateTimeout(timeout);
        var machineId = report == null
            ? null
            : report.get("machine_id");
        if (
            !(machineId instanceof String id)
                || !MachineHeartbeatClient.MACHINE_ID_PATTERN
                    .matcher(id)
                    .matches()
        ) {
            throw new MachineReportException(
                "report machine_id is invalid"
            );
        }
        var response = send(
            "upload request failed",
            "/api/v1/machines/" + id + "/inventory",
            normalizeBaseUrl(apiUrl),
            token,
            report,
            timeout
        );
        return responseObject(
            response,
            token,
            "upload response was not valid JSON",
            "upload response must be a JSON object"
        );
    }

    public Map<String, Object> emitIncidents(
        List<Map<String, Object>> incidents,
        String apiUrl,
        String token,
        double timeout
    ) {
        if (token == null || token.isEmpty()) {
            throw new MachineReportException("API token is empty");
        }
        validateTimeout(timeout);
        var base = normalizeBaseUrl(apiUrl);
        int created = 0;
        int deduplicated = 0;
        var items = new ArrayList<Map<String, Object>>();
        var list = incidents == null ? List.<Map<String, Object>>of() : incidents;
        for (var incident : list) {
            var response = send(
                "incident request failed",
                "/api/v1/incidents",
                base,
                token,
                incident,
                timeout
            );
            var body = responseObject(
                response,
                token,
                "incident response was not valid JSON",
                "incident response must be a JSON object"
            );
            boolean itemCreated = response.statusCode() == 201;
            if (itemCreated) {
                created++;
            } else {
                deduplicated++;
            }
            var item = new LinkedHashMap<String, Object>();
            item.put("incident_id", body.get("incident_id"));
            item.put(
                "fingerprint",
                NotificationTemplates.isTruthy(
                    body.get("fingerprint")
                )
                    ? body.get("fingerprint")
                    : incident.get("fingerprint")
            );
            item.put("status", body.get("status"));
            item.put(
                "severity",
                NotificationTemplates.isTruthy(body.get("severity"))
                    ? body.get("severity")
                    : incident.get("severity")
            );
            item.put("created", itemCreated);
            item.put("deduplicated", !itemCreated);
            items.add(item);
        }
        var result = new LinkedHashMap<String, Object>();
        result.put("total", list.size());
        result.put("created", created);
        result.put("deduplicated", deduplicated);
        result.put("items", List.copyOf(items));
        return result;
    }

    private ApprovalHttpTransport.Response send(
        String failurePrefix,
        String path,
        String baseUrl,
        String token,
        Object payload,
        double timeout
    ) {
        var headers = new LinkedHashMap<String, String>();
        headers.put("Accept", "application/json");
        headers.put("Content-Type", "application/json");
        headers.put("Authorization", "Bearer " + token);
        try {
            return transport.send(
                new ApprovalHttpTransport.Request(
                    "POST",
                    URI.create(baseUrl + path),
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
            throw new MachineReportException(
                failurePrefix + ": "
                    + exception.getClass().getSimpleName(),
                exception
            );
        } catch (RuntimeException exception) {
            throw new MachineReportException(
                failurePrefix + ": "
                    + exception.getClass().getSimpleName(),
                exception
            );
        }
    }

    private Map<String, Object> responseObject(
        ApprovalHttpTransport.Response response,
        String token,
        String invalidJsonMessage,
        String nonObjectMessage
    ) {
        var text = responseText(response);
        if (response.statusCode() >= 400) {
            var code = "HTTP_ERROR";
            var message = "HTTP " + response.statusCode();
            try {
                var body = CODEC.readMap(text);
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
            } catch (RuntimeException ignored) {
                // Keep the stable HTTP fallback for non-JSON errors.
            }
            var safe = Redactor.redactText(message, 300)
                .replace(token, "[REDACTED]");
            throw new MachineUploadException(
                code,
                safe,
                response.statusCode()
            );
        }
        Object parsed;
        try {
            parsed = CODEC.parse(text);
        } catch (RuntimeException exception) {
            throw new MachineUploadException(
                "INVALID_RESPONSE",
                invalidJsonMessage,
                response.statusCode()
            );
        }
        if (!(parsed instanceof Map<?, ?> map)) {
            throw new MachineUploadException(
                "INVALID_RESPONSE",
                nonObjectMessage,
                response.statusCode()
            );
        }
        var result = new LinkedHashMap<String, Object>();
        map.forEach((key, value) ->
            result.put(String.valueOf(key), value)
        );
        return result;
    }

    private static void validateTimeout(double timeout) {
        if (!Double.isFinite(timeout) || timeout <= 0) {
            throw new MachineReportException("timeout must be positive");
        }
    }

    private static String normalizeBaseUrl(String value) {
        var result = value == null ? "" : value;
        while (result.endsWith("/")) {
            result = result.substring(0, result.length() - 1);
        }
        return result;
    }

    private static String responseText(
        ApprovalHttpTransport.Response response
    ) {
        return new String(
            response.body() == null
                ? new byte[0]
                : response.body(),
            StandardCharsets.UTF_8
        );
    }
}
