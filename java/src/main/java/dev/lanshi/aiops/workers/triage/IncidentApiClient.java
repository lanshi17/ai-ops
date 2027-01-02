package dev.lanshi.aiops.workers.triage;

import dev.lanshi.aiops.infrastructure.integrations.approvals.ApprovalHttpTransport;
import dev.lanshi.aiops.infrastructure.integrations.approvals.ApprovalHttpTransportException;
import dev.lanshi.aiops.infrastructure.integrations.approvals.JdkApprovalHttpTransport;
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
 * Small Incident API client used by the triage worker.
 */
public final class IncidentApiClient implements AutoCloseable {

    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );
    private static final char[] HEX = "0123456789ABCDEF".toCharArray();

    private final String baseUrl;
    private final String token;
    private final double timeoutSeconds;
    private final ApprovalHttpTransport transport;

    public IncidentApiClient(String baseUrl, String token) {
        this(
            baseUrl,
            token,
            20.0,
            new JdkApprovalHttpTransport()
        );
    }

    public IncidentApiClient(
        String baseUrl,
        String token,
        double timeoutSeconds,
        ApprovalHttpTransport transport
    ) {
        this.baseUrl = stripTrailingSlash(baseUrl);
        this.token = token;
        this.timeoutSeconds = timeoutSeconds;
        this.transport = transport;
    }

    @Override
    public void close() {
        transport.close();
    }

    public List<Map<String, Object>> listIncidents(
        String status,
        int limit
    ) {
        var params = new LinkedHashMap<String, String>();
        params.put("status", status);
        params.put("limit", String.valueOf(limit));
        var data = request("GET", "/api/v1/incidents", params, null);
        return itemList(data.get("items"));
    }

    public List<Map<String, Object>> listIncidents(String status) {
        return listIncidents(status, 50);
    }

    public Map<String, Object> getIncident(String incidentId) {
        return request(
            "GET",
            "/api/v1/incidents/" + encode(incidentId),
            null,
            null
        );
    }

    public List<Map<String, Object>> getApprovals(String incidentId) {
        var data = request(
            "GET",
            "/api/v1/incidents/" + encode(incidentId) + "/approvals",
            null,
            null
        );
        return itemList(data.get("approvals"));
    }

    public Map<String, Object> createDshPiPermissionRequest(
        String incidentId,
        String sessionId,
        String toolName,
        String callId,
        String reason,
        int ttlSeconds
    ) {
        var body = new LinkedHashMap<String, Object>();
        body.put("tool_name", toolName);
        body.put("ttl_seconds", ttlSeconds);
        if (truthy(sessionId)) {
            body.put("session_id", sessionId);
        }
        if (truthy(callId)) {
            body.put("call_id", callId);
        }
        if (truthy(reason)) {
            body.put("reason", reason);
        }
        return request(
            "POST",
            "/api/v1/incidents/" + encode(incidentId)
                + "/dsh-pi/permission-requests",
            null,
            body
        );
    }

    public Map<String, Object> createDshPiPermissionRequest(
        String incidentId,
        String sessionId,
        String toolName,
        String callId,
        String reason
    ) {
        return createDshPiPermissionRequest(
            incidentId,
            sessionId,
            toolName,
            callId,
            reason,
            600
        );
    }

    public Map<String, Object> getDshPiPermissionRequest(
        String incidentId,
        String requestId
    ) {
        return request(
            "GET",
            "/api/v1/incidents/" + encode(incidentId)
                + "/dsh-pi/permission-requests/" + encode(requestId),
            null,
            null
        );
    }

    public Map<String, Object> decideDshPiPermissionRequest(
        String incidentId,
        String requestId,
        String decision
    ) {
        var body = new LinkedHashMap<String, Object>();
        body.put("decision", decision);
        return request(
            "POST",
            "/api/v1/incidents/" + encode(incidentId)
                + "/dsh-pi/permission-requests/" + encode(requestId)
                + "/decision",
            null,
            body
        );
    }

    public Map<String, Object> transition(
        String incidentId,
        String targetStatus,
        String requestId,
        String reason,
        String operator
    ) {
        var body = new LinkedHashMap<String, Object>();
        body.put("target_status", targetStatus);
        body.put("operator", operator == null ? "system" : operator);
        body.put("request_id", requestId);
        if (truthy(reason)) {
            body.put("reason", reason);
        }
        return request(
            "POST",
            "/api/v1/incidents/" + encode(incidentId) + "/transition",
            null,
            body
        );
    }

    public Map<String, Object> transition(
        String incidentId,
        String targetStatus,
        String requestId
    ) {
        return transition(
            incidentId,
            targetStatus,
            requestId,
            null,
            "system"
        );
    }

    public Map<String, Object> recordDiagnosis(
        String incidentId,
        Map<String, Object> payload
    ) {
        var body = new LinkedHashMap<String, Object>();
        if (payload != null) {
            body.putAll(payload);
        }
        if (!body.containsKey("guidance_request_id")) {
            body.put("guidance_request_id", "");
        }
        return request(
            "POST",
            "/api/v1/incidents/" + encode(incidentId) + "/ai-diagnosis",
            null,
            body
        );
    }

    public Map<String, Object> recordExecution(
        String incidentId,
        Map<String, Object> payload
    ) {
        return request(
            "POST",
            "/api/v1/incidents/" + encode(incidentId) + "/execution",
            null,
            payload
        );
    }

    public Map<String, Object> recordHealthCheck(
        String incidentId,
        Map<String, Object> payload
    ) {
        return request(
            "POST",
            "/api/v1/incidents/" + encode(incidentId) + "/health-check",
            null,
            payload
        );
    }

    public Map<String, Object> bindFeishuThread(
        String incidentId,
        String chatId,
        String messageId
    ) {
        var body = new LinkedHashMap<String, Object>();
        body.put("chat_id", chatId);
        body.put("message_id", messageId);
        return request(
            "POST",
            "/api/v1/incidents/" + encode(incidentId) + "/feishu-thread",
            null,
            body
        );
    }

    public Map<String, Object> claimJob(
        String machineId,
        String workerId,
        Integer leaseSeconds
    ) {
        var body = new LinkedHashMap<String, Object>();
        if (truthy(workerId)) {
            body.put("worker_id", workerId);
        }
        if (leases(leaseSeconds)) {
            body.put("lease_seconds", leaseSeconds);
        }
        var data = request(
            "POST",
            "/api/v1/machines/" + encode(machineId) + "/jobs/claim",
            null,
            body
        );
        var result = new LinkedHashMap<String, Object>();
        result.put(
            "job",
            data.get("job") instanceof Map<?, ?> job
                ? toStringMap(job)
                : null
        );
        return result;
    }

    public Map<String, Object> createJob(
        String action,
        String target,
        Map<String, Object> params,
        String incidentId,
        String machineId,
        String source,
        String requestedBy,
        String riskLevel,
        String idempotencyKey
    ) {
        var body = new LinkedHashMap<String, Object>();
        body.put("action", action);
        body.put("target", target);
        body.put("params", params == null ? Map.of() : params);
        body.put(
            "risk_level",
            riskLevel == null ? "medium" : riskLevel
        );
        if (truthy(incidentId)) {
            body.put("incident_id", incidentId);
        }
        if (truthy(machineId)) {
            body.put("machine_id", machineId);
        }
        if (truthy(requestedBy)) {
            body.put("requested_by", requestedBy);
        }
        if (truthy(idempotencyKey)) {
            body.put("idempotency_key", idempotencyKey);
        }
        return request("POST", "/api/v1/jobs", null, body);
    }

    public Map<String, Object> heartbeatJob(
        String jobId,
        String leaseToken,
        Integer leaseSeconds
    ) {
        var body = new LinkedHashMap<String, Object>();
        body.put("lease_token", leaseToken);
        if (leases(leaseSeconds)) {
            body.put("lease_seconds", leaseSeconds);
        }
        return request(
            "POST",
            "/api/v1/jobs/" + encode(jobId) + "/heartbeat",
            null,
            body
        );
    }

    public Map<String, Object> completeJob(
        String jobId,
        String leaseToken,
        Map<String, Object> result,
        int exitCode,
        int durationMs,
        String logSummary
    ) {
        var body = new LinkedHashMap<String, Object>();
        body.put("lease_token", leaseToken);
        body.put("result", result == null ? Map.of() : result);
        body.put("exit_code", exitCode);
        body.put("duration_ms", durationMs);
        if (truthy(logSummary)) {
            body.put("log_summary", logSummary);
        }
        return request(
            "POST",
            "/api/v1/jobs/" + encode(jobId) + "/complete",
            null,
            body
        );
    }

    public Map<String, Object> failJob(
        String jobId,
        String leaseToken,
        Map<String, Object> error,
        Map<String, Object> result,
        int exitCode,
        int durationMs,
        String logSummary
    ) {
        var body = new LinkedHashMap<String, Object>();
        body.put("lease_token", leaseToken);
        body.put("error", error == null ? Map.of() : error);
        body.put("result", result == null ? Map.of() : result);
        body.put("exit_code", exitCode);
        body.put("duration_ms", durationMs);
        if (truthy(logSummary)) {
            body.put("log_summary", logSummary);
        }
        return request(
            "POST",
            "/api/v1/jobs/" + encode(jobId) + "/fail",
            null,
            body
        );
    }

    public List<Map<String, Object>> searchKnowledge(
        String service,
        String alertName,
        int limit
    ) {
        var params = new LinkedHashMap<String, String>();
        params.put("status", "approved");
        params.put("limit", String.valueOf(limit));
        if (truthy(service)) {
            params.put("service", service);
        }
        if (truthy(alertName)) {
            params.put("alert_name", alertName);
        }
        var data = request("GET", "/api/v1/knowledge", params, null);
        return itemList(data.get("items"));
    }

    public Map<String, Object> appendJobLog(
        String jobId,
        String leaseToken,
        String level,
        String message,
        Map<String, Object> data
    ) {
        var body = new LinkedHashMap<String, Object>();
        body.put("lease_token", leaseToken);
        body.put("level", level == null ? "info" : level);
        body.put("message", message);
        body.put("data", data == null ? Map.of() : data);
        return request(
            "POST",
            "/api/v1/jobs/" + encode(jobId) + "/logs",
            null,
            body
        );
    }

    private Map<String, Object> request(
        String method,
        String path,
        Map<String, String> params,
        Map<String, Object> body
    ) {
        var headers = new LinkedHashMap<String, String>();
        headers.put("Content-Type", "application/json");
        headers.put("Accept", "application/json");
        if (token != null && !token.isEmpty()) {
            headers.put("Authorization", "Bearer " + token);
        }
        var url = baseUrl + path;
        if (params != null && !params.isEmpty()) {
            var query = new StringBuilder();
            for (var entry : params.entrySet()) {
                if (!query.isEmpty()) {
                    query.append('&');
                }
                query.append(encode(entry.getKey()))
                    .append('=')
                    .append(encode(entry.getValue()));
            }
            url += "?" + query;
        }
        ApprovalHttpTransport.Response response;
        try {
            response = transport.send(
                new ApprovalHttpTransport.Request(
                    method,
                    URI.create(url),
                    headers,
                    body == null ? null : CODEC.write(body),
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
            throw new TriageApiError(
                "TRIAGE_API_UNAVAILABLE",
                "Incident API request failed: "
                    + exception.getClass().getSimpleName()
            );
        } catch (RuntimeException exception) {
            throw new TriageApiError(
                "TRIAGE_API_UNAVAILABLE",
                "Incident API request failed: "
                    + exception.getClass().getSimpleName()
            );
        }
        var text = new String(
            response.body() == null
                ? new byte[0]
                : response.body(),
            StandardCharsets.UTF_8
        );
        Map<String, Object> data = null;
        try {
            data = CODEC.readMap(text);
        } catch (RuntimeException ignored) {
            // Non-JSON bodies are handled by the error/validation branches.
        }
        if (response.statusCode() >= 400) {
            var code = data != null && truthy(data.get("code"))
                ? String.valueOf(data.get("code"))
                : "TRIAGE_API_ERROR";
            var rawMessage = data != null
                    && truthy(data.get("message"))
                ? String.valueOf(data.get("message"))
                : "HTTP " + response.statusCode();
            var message = Redactor.redactText(rawMessage, 300);
            if (token != null && !token.isEmpty()) {
                message = message.replace(token, "[REDACTED]");
            }
            throw new TriageApiError(
                code,
                message,
                response.statusCode()
            );
        }
        if (data == null) {
            throw new TriageApiError(
                "TRIAGE_API_ERROR",
                "Incident API returned non-JSON"
            );
        }
        return data;
    }

    private static List<Map<String, Object>> itemList(Object value) {
        if (!(value instanceof List<?> items)) {
            return List.of();
        }
        var result = new ArrayList<Map<String, Object>>();
        for (var item : items) {
            if (item instanceof Map<?, ?> map) {
                result.add(toStringMap(map));
            }
        }
        return result;
    }

    private static Map<String, Object> toStringMap(Map<?, ?> map) {
        var result = new LinkedHashMap<String, Object>();
        map.forEach((key, value) -> result.put(String.valueOf(key), value));
        return result;
    }

    private static boolean truthy(Object value) {
        if (value == null) {
            return false;
        }
        if (value instanceof String text) {
            return !text.isEmpty();
        }
        if (value instanceof Boolean flag) {
            return flag;
        }
        if (value instanceof Number number) {
            return number.doubleValue() != 0.0;
        }
        return true;
    }

    private static boolean leases(Integer leaseSeconds) {
        return leaseSeconds != null && leaseSeconds > 0;
    }

    private static String stripTrailingSlash(String value) {
        var result = value == null ? "" : value;
        while (result.endsWith("/")) {
            result = result.substring(0, result.length() - 1);
        }
        return result;
    }

    private static String encode(String value) {
        var text = value == null ? "" : value;
        var out = new StringBuilder();
        for (byte item : text.getBytes(StandardCharsets.UTF_8)) {
            int code = item & 0xff;
            if (
                (code >= 'A' && code <= 'Z')
                    || (code >= 'a' && code <= 'z')
                    || (code >= '0' && code <= '9')
                    || code == '-'
                    || code == '_'
                    || code == '.'
                    || code == '~'
            ) {
                out.append((char) code);
            } else {
                out.append('%')
                    .append(HEX[code >>> 4])
                    .append(HEX[code & 0x0f]);
            }
        }
        return out.toString();
    }
}
