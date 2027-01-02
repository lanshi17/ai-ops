package dev.lanshi.aiops.infrastructure.integrations.ai;

import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import dev.lanshi.aiops.infrastructure.security.Redactor;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import tools.jackson.databind.json.JsonMapper;

/**
 * Assembles redacted AI context, calls the configured agent adapter and applies
 * local schema/action policy before returning a diagnosis.
 */
public final class OpenClawAdapter {

    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );

    private final AiDiagnosisClient client;
    private final AiPolicyService policyService;
    private final Settings settings;

    public OpenClawAdapter(
        AiDiagnosisClient client,
        Settings settings
    ) {
        this(client, new AiPolicyService(settings), settings);
    }

    public OpenClawAdapter(
        AiDiagnosisClient client,
        AiPolicyService policyService,
        Settings settings
    ) {
        this.client = client;
        this.policyService = policyService;
        this.settings = settings;
    }

    public AiDiagnosisResult evaluate(Map<String, Object> context) {
        var aiInput = AiInputBuilder.build(context);
        var incidentId = String.valueOf(aiInput.get("incident_id"));
        var rawOutput = client.requestDiagnosis(aiInput);
        var policy = policyService.review(rawOutput, incidentId);
        return new AiDiagnosisResult(
            policy.output(),
            policy,
            aiInput
        );
    }

    public Map<String, Object> diagnose(Map<String, Object> context) {
        return evaluate(context).output();
    }

    public Map<String, Object> writeDiagnosis(
        String incidentId,
        Map<String, Object> output,
        String apiBaseUrl,
        String apiToken
    ) {
        return writeDiagnosis(
            incidentId,
            output,
            apiBaseUrl,
            apiToken,
            new JdkHttpClientTransport(),
            10.0
        );
    }

    public Map<String, Object> writeDiagnosis(
        String incidentId,
        Map<String, Object> output,
        String apiBaseUrl,
        String apiToken,
        OpenClawTransport transport,
        double timeoutSeconds
    ) {
        var url = stripTrailingSlash(apiBaseUrl)
            + "/api/v1/incidents/" + incidentId + "/ai-diagnosis";
        var headers = new LinkedHashMap<String, String>();
        headers.put("Authorization", "Bearer " + apiToken);
        headers.put("Content-Type", "application/json");
        OpenClawTransport.Response response;
        try {
            response = transport.send(
                new OpenClawTransport.Request(
                    "POST",
                    URI.create(url),
                    headers,
                    CODEC.write(output),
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
                    "AI_UPSTREAM_ERROR",
                    "Incident API write timed out",
                    null,
                    true
                );
            }
            throw new OpenClawError(
                "AI_UPSTREAM_ERROR",
                "Incident API write failed",
                null,
                true
            );
        }
        var text = new String(
            response.body() == null
                ? new byte[0]
                : response.body(),
            StandardCharsets.UTF_8
        );
        if (response.statusCode() >= 400) {
            var message = "Incident API rejected AI diagnosis";
            try {
                var body = CODEC.readMap(text);
                if (
                    body != null
                        && body.get("message") instanceof String detail
                ) {
                    message = Redactor.redactText(detail, 300);
                }
            } catch (RuntimeException ignored) {
                // Keep the stable fallback error message.
            }
            throw new OpenClawError(
                "AI_UPSTREAM_ERROR",
                message,
                response.statusCode(),
                false
            );
        }
        if (text.isBlank()) {
            return Map.of();
        }
        try {
            var parsed = CODEC.parse(text);
            if (parsed instanceof Map<?, ?> map) {
                var result = new LinkedHashMap<String, Object>();
                map.forEach((key, value) ->
                    result.put(String.valueOf(key), value)
                );
                return result;
            }
            return Map.of();
        } catch (RuntimeException exception) {
            return Map.of();
        }
    }

    private static String stripTrailingSlash(String value) {
        var result = value;
        while (result.endsWith("/")) {
            result = result.substring(0, result.length() - 1);
        }
        return result;
    }
}
