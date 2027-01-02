package dev.lanshi.aiops.infrastructure.integrations.ai;

import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import dev.lanshi.aiops.infrastructure.security.Redactor;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import tools.jackson.databind.json.JsonMapper;

/**
 * Thin Incident API client used by the local dsh-pi diagnosis CLI for fetch,
 * transition and diagnosis writeback.
 */
public final class IncidentApiClient implements AutoCloseable {

    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );
    private static final double DEFAULT_TIMEOUT_SECONDS = 20.0;

    private final String baseUrl;
    private final String token;
    private final double timeoutSeconds;
    private final OpenClawTransport transport;

    public IncidentApiClient(String baseUrl, String token) {
        this(
            baseUrl,
            token,
            DEFAULT_TIMEOUT_SECONDS,
            new JdkHttpClientTransport()
        );
    }

    public IncidentApiClient(
        String baseUrl,
        String token,
        double timeoutSeconds,
        OpenClawTransport transport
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

    public Map<String, Object> fetchIncident(String incidentId) {
        var response = send(
            "GET",
            incidentUrl(incidentId),
            null
        );
        if (response.statusCode() >= 400) {
            throw httpError(response, "Incident API get failed");
        }
        var text = responseText(response);
        Object parsed;
        try {
            parsed = CODEC.parse(text);
        } catch (RuntimeException exception) {
            throw new OpenClawError(
                "AI_UPSTREAM_ERROR",
                "Incident API returned non-JSON"
            );
        }
        if (!(parsed instanceof Map<?, ?> map)) {
            throw new OpenClawError(
                "AI_UPSTREAM_ERROR",
                "Incident API returned invalid incident"
            );
        }
        return toStringMap(map);
    }

    public Map<String, Object> transitionIncident(
        String incidentId,
        String targetStatus
    ) {
        var payload = new LinkedHashMap<String, Object>();
        payload.put("target_status", targetStatus);
        payload.put("reason", "dsh-pi AI diagnosis");
        var response = send(
            "POST",
            incidentUrl(incidentId) + "/transition",
            CODEC.write(payload)
        );
        if (response.statusCode() >= 400) {
            throw httpError(
                response,
                "Incident API transition to " + targetStatus + " failed"
            );
        }
        return optionalObject(response);
    }

    public Map<String, Object> writeDiagnosis(
        String incidentId,
        Map<String, Object> output
    ) {
        var response = send(
            "POST",
            incidentUrl(incidentId) + "/ai-diagnosis",
            CODEC.write(output)
        );
        if (response.statusCode() >= 400) {
            throw httpError(
                response,
                "Incident API rejected AI diagnosis"
            );
        }
        return optionalObject(response);
    }

    private OpenClawTransport.Response send(
        String method,
        String url,
        String body
    ) {
        var headers = new LinkedHashMap<String, String>();
        headers.put("Accept", "application/json");
        headers.put("Content-Type", "application/json");
        if (token != null && !token.isEmpty()) {
            headers.put("Authorization", "Bearer " + token);
        }
        try {
            return transport.send(
                new OpenClawTransport.Request(
                    method,
                    URI.create(url),
                    headers,
                    body,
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
            throw new OpenClawError(
                "AI_UPSTREAM_ERROR",
                exception.timeout()
                    ? "Incident API request timed out"
                    : "Incident API request failed",
                null,
                exception.timeout()
            );
        } catch (RuntimeException exception) {
            throw new OpenClawError(
                "AI_UPSTREAM_ERROR",
                "Incident API request failed: "
                    + exception.getClass().getSimpleName(),
                null,
                false
            );
        }
    }

    private Map<String, Object> optionalObject(
        OpenClawTransport.Response response
    ) {
        var text = responseText(response);
        try {
            var parsed = CODEC.parse(text);
            if (parsed instanceof Map<?, ?> map) {
                return toStringMap(map);
            }
        } catch (RuntimeException ignored) {
            // Match the Python adapter: empty/non-object success body is {}.
        }
        return Map.of();
    }

    private static OpenClawError httpError(
        OpenClawTransport.Response response,
        String message
    ) {
        var detail = "";
        try {
            var parsed = CODEC.parse(responseText(response));
            if (parsed instanceof Map<?, ?> map) {
                var selected = firstTruthy(
                    map.get("message"),
                    map.get("detail")
                );
                if (selected != null) {
                    detail = Redactor.redactText(
                        String.valueOf(selected),
                        300
                    );
                }
            }
        } catch (RuntimeException ignored) {
            // Non-JSON error body falls back to the stable HTTP message.
        }
        var text = message + " (HTTP " + response.statusCode() + ")";
        if (!detail.isEmpty()) {
            text += ": " + detail;
        }
        return new OpenClawError(
            "AI_UPSTREAM_ERROR",
            text,
            response.statusCode(),
            false
        );
    }

    private String incidentUrl(String incidentId) {
        return baseUrl
            + "/api/v1/incidents/"
            + encodePathSegment(incidentId);
    }

    private static String responseText(
        OpenClawTransport.Response response
    ) {
        return new String(
            response.body() == null
                ? new byte[0]
                : response.body(),
            StandardCharsets.UTF_8
        );
    }

    private static Map<String, Object> toStringMap(Map<?, ?> map) {
        var result = new LinkedHashMap<String, Object>();
        map.forEach((key, value) -> result.put(String.valueOf(key), value));
        return result;
    }

    private static Object firstTruthy(Object... values) {
        for (var value : values) {
            if (value == null) {
                continue;
            }
            if (value instanceof String text && text.isEmpty()) {
                continue;
            }
            if (value instanceof Boolean bool && !bool) {
                continue;
            }
            return value;
        }
        return null;
    }

    private static String stripTrailingSlash(String value) {
        var result = value == null ? "" : value;
        while (result.endsWith("/")) {
            result = result.substring(0, result.length() - 1);
        }
        return result;
    }

    private static String encodePathSegment(String value) {
        var out = new StringBuilder();
        var hex = "0123456789ABCDEF";
        for (byte item : value.getBytes(StandardCharsets.UTF_8)) {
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
                    .append(hex.charAt(code >>> 4))
                    .append(hex.charAt(code & 0x0f));
            }
        }
        return out.toString();
    }
}
