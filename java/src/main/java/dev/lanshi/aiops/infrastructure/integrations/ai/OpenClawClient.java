package dev.lanshi.aiops.infrastructure.integrations.ai;

import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import dev.lanshi.aiops.infrastructure.security.Redactor;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import tools.jackson.databind.json.JsonMapper;

/**
 * Thin platform adapter for the independently deployed OpenClaw ops-agent over
 * its platform-specific Responses-style HTTP endpoint. Uses JDK HttpClient;
 * does not implement or wrap a generic AI/LLM SDK.
 */
public final class OpenClawClient
    implements AiDiagnosisClient, AutoCloseable {

    private static final Set<String> REQUIRED_FIELDS = Set.of(
        "incident_id",
        "diagnosis",
        "confidence",
        "recommendation",
        "proposed_action",
        "risk_level",
        "require_human",
        "evidence",
        "reasoning_summary"
    );
    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );

    private final String baseUrl;
    private final String apiKey;
    private final String agentId;
    private final String responsesPath;
    private final double timeoutSeconds;
    private final int maxResponseBytes;
    private final OpenClawTransport transport;

    public OpenClawClient(String baseUrl) {
        this(
            baseUrl,
            null,
            "ops-agent",
            "/v1/responses",
            15.0,
            65536,
            new JdkHttpClientTransport()
        );
    }

    public OpenClawClient(
        String baseUrl,
        String apiKey,
        String agentId,
        String responsesPath,
        double timeoutSeconds,
        int maxResponseBytes,
        OpenClawTransport transport
    ) {
        this.baseUrl = stripTrailingSlash(baseUrl);
        this.apiKey = apiKey;
        this.agentId = agentId;
        this.responsesPath = responsesPath.startsWith("/")
            ? responsesPath
            : "/" + responsesPath;
        this.timeoutSeconds = timeoutSeconds;
        this.maxResponseBytes = maxResponseBytes;
        this.transport = transport;
    }

    @Override
    public Map<String, Object> requestDiagnosis(
        Map<String, Object> aiInput
    ) {
        var headers = new LinkedHashMap<String, String>();
        headers.put("Content-Type", "application/json");
        headers.put("Accept", "application/json");
        headers.put("User-Agent", "unified-aiops-openclaw-adapter/0.1");
        if (apiKey != null && !apiKey.isEmpty()) {
            headers.put("Authorization", "Bearer " + apiKey);
        }
        var body = new LinkedHashMap<String, Object>();
        body.put("agent_id", agentId);
        body.put("input", aiInput);
        body.put("max_output_bytes", maxResponseBytes);
        OpenClawTransport.Response response;
        try {
            response = transport.send(
                new OpenClawTransport.Request(
                    "POST",
                    URI.create(baseUrl + responsesPath),
                    headers,
                    CODEC.write(body),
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
        } catch (OpenClawTransportException exception) {
            if (exception.timeout()) {
                throw new OpenClawError(
                    "AI_TIMEOUT",
                    "OpenClaw request timed out",
                    null,
                    true
                );
            }
            throw new OpenClawError(
                "AI_UPSTREAM_ERROR",
                "OpenClaw request failed: "
                    + exception.getClass().getSimpleName(),
                null,
                true
            );
        } catch (RuntimeException exception) {
            throw new OpenClawError(
                "AI_UPSTREAM_ERROR",
                "OpenClaw request failed: "
                    + exception.getClass().getSimpleName(),
                null,
                true
            );
        }
        var content = response.body() == null
            ? new byte[0]
            : response.body();
        if (content.length > maxResponseBytes) {
            throw new OpenClawError(
                "AI_UPSTREAM_ERROR",
                "OpenClaw response exceeded maximum size",
                response.statusCode(),
                false
            );
        }
        int status = response.statusCode();
        if (status >= 500) {
            throw new OpenClawError(
                "AI_UPSTREAM_ERROR",
                "OpenClaw returned HTTP " + status,
                status,
                true
            );
        }
        if (status >= 400) {
            throw new OpenClawError(
                "AI_UPSTREAM_ERROR",
                "OpenClaw rejected the request with HTTP " + status,
                status,
                status == 429
            );
        }
        var text = new String(content, StandardCharsets.UTF_8);
        if (text.trim().isEmpty()) {
            throw new OpenClawError(
                "AI_EMPTY_RESPONSE",
                "OpenClaw returned an empty response"
            );
        }
        Object payload;
        try {
            payload = CODEC.parse(text);
        } catch (RuntimeException exception) {
            throw new OpenClawError(
                "AI_INVALID_OUTPUT",
                "OpenClaw response is not valid JSON"
            );
        }
        try {
            return extractJsonCandidate(payload);
        } catch (OpenClawError error) {
            throw new OpenClawError(
                error.code(),
                Redactor.redactText(error.getMessage(), 500),
                error.upstreamStatus(),
                error.retryable()
            );
        }
    }

    @Override
    public void close() {
        transport.close();
    }

    private static Map<String, Object> extractJsonCandidate(
        Object payload
    ) {
        if (payload instanceof String value) {
            var text = value.strip();
            if (text.isEmpty()) {
                throw new OpenClawError(
                    "AI_EMPTY_RESPONSE",
                    "OpenClaw returned an empty response"
                );
            }
            Object parsed;
            try {
                parsed = CODEC.parse(text);
            } catch (RuntimeException exception) {
                throw new OpenClawError(
                    "AI_INVALID_OUTPUT",
                    "OpenClaw response text is not valid JSON"
                );
            }
            if (parsed instanceof Map<?, ?> map) {
                return stringKeyedMap(map);
            }
            throw new OpenClawError(
                "AI_INVALID_OUTPUT",
                "OpenClaw response is not a JSON object"
            );
        }
        if (payload instanceof List<?> list) {
            for (var item : list) {
                try {
                    return extractJsonCandidate(item);
                } catch (OpenClawError ignored) {
                    // Continue searching sibling items.
                }
            }
            throw new OpenClawError(
                "AI_INVALID_OUTPUT",
                "OpenClaw response list did not contain a JSON diagnosis"
            );
        }
        if (!(payload instanceof Map<?, ?> rawMap)) {
            throw new OpenClawError(
                "AI_INVALID_OUTPUT",
                "OpenClaw response is not a JSON object"
            );
        }
        var map = stringKeyedMap(rawMap);
        if (map.keySet().containsAll(REQUIRED_FIELDS)) {
            return map;
        }
        if (map.containsKey("output_text")) {
            return extractJsonCandidate(map.get("output_text"));
        }
        if (map.containsKey("output")) {
            return extractJsonCandidate(map.get("output"));
        }
        if (map.containsKey("response")) {
            return extractJsonCandidate(map.get("response"));
        }
        if (map.containsKey("result")) {
            return extractJsonCandidate(map.get("result"));
        }
        if (
            map.get("choices") instanceof List<?> choices
                && !choices.isEmpty()
                && choices.getFirst() instanceof Map<?, ?> first
                && first.get("message") instanceof Map<?, ?> message
                && message.containsKey("content")
        ) {
            return extractJsonCandidate(message.get("content"));
        }
        if (map.containsKey("content")) {
            return extractJsonCandidate(map.get("content"));
        }
        for (var textKey : List.of("text", "output_text")) {
            if (map.get(textKey) instanceof String text) {
                try {
                    return extractJsonCandidate(text);
                } catch (OpenClawError ignored) {
                    // Try another candidate or fall through to error.
                }
            }
        }
        if (
            map.containsKey("diagnosis")
                && map.containsKey("proposed_action")
        ) {
            return map;
        }
        throw new OpenClawError(
            "AI_INVALID_OUTPUT",
            "OpenClaw response did not contain a diagnosis object"
        );
    }

    private static Map<String, Object> stringKeyedMap(Map<?, ?> raw) {
        var result = new LinkedHashMap<String, Object>();
        raw.forEach((key, value) ->
            result.put(String.valueOf(key), value)
        );
        return result;
    }

    private static String stripTrailingSlash(String value) {
        var result = value;
        while (result.endsWith("/")) {
            result = result.substring(0, result.length() - 1);
        }
        return result;
    }
}
