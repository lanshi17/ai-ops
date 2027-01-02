package dev.lanshi.aiops.infrastructure.integrations.ai;

import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import dev.lanshi.aiops.infrastructure.security.Redactor;
import java.nio.ByteBuffer;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import tools.jackson.databind.json.JsonMapper;

/**
 * Builds a bounded, redacted AI input context (CONTRACT-AI-ADAPTER input
 * boundary).
 */
public final class AiInputBuilder {

    public static final int MAX_AI_INPUT_BYTES = 131072;
    private static final Set<String> ALLOWED_INPUT_FIELDS = Set.of(
        "incident_id",
        "source",
        "service",
        "target",
        "alert",
        "severity",
        "logs",
        "metrics",
        "remediation_result",
        "operator_guidance",
        "diagnostic_context",
        "knowledge"
    );
    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );

    private AiInputBuilder() {}

    public static Map<String, Object> build(Object payload) {
        if (!(payload instanceof Map<?, ?> rawPayload)) {
            throw new ApiError(
                ErrorCode.VALIDATION_ERROR,
                "AI context must be an object"
            );
        }
        var payloadMap = new LinkedHashMap<String, Object>();
        rawPayload.forEach((key, value) ->
            payloadMap.put(String.valueOf(key), value)
        );
        var unknown = new TreeSet<String>();
        for (var key : payloadMap.keySet()) {
            if (!ALLOWED_INPUT_FIELDS.contains(key)) {
                unknown.add(key);
            }
        }
        if (!unknown.isEmpty()) {
            throw new ApiError(
                ErrorCode.VALIDATION_ERROR,
                "Unknown AI context fields",
                Map.of("unknown", List.copyOf(unknown))
            );
        }
        var incidentIdValue = payloadMap.get("incident_id");
        if (
            !(incidentIdValue instanceof String incidentId)
                || incidentId.isBlank()
        ) {
            throw new ApiError(
                ErrorCode.VALIDATION_ERROR,
                "incident_id is required for AI context"
            );
        }
        var safe = new LinkedHashMap<String, Object>();
        safe.put(
            "incident_id",
            truncateCodePoints(incidentId.strip(), 128)
        );
        safe.put(
            "source",
            boundedText(payloadMap.getOrDefault("source", ""), 128)
        );
        safe.put(
            "service",
            boundedText(payloadMap.getOrDefault("service", ""), 256)
        );
        safe.put(
            "target",
            boundedText(payloadMap.getOrDefault("target", ""), 256)
        );
        safe.put(
            "severity",
            boundedText(payloadMap.getOrDefault("severity", ""), 32)
        );
        safe.put(
            "alert",
            Redactor.redactData(
                payloadMap.getOrDefault("alert", Map.of()),
                1024,
                8,
                80
            )
        );
        safe.put(
            "logs",
            boundedText(payloadMap.getOrDefault("logs", ""), 16384)
        );
        safe.put(
            "metrics",
            Redactor.redactData(
                payloadMap.getOrDefault("metrics", Map.of()),
                512,
                8,
                80
            )
        );
        safe.put(
            "remediation_result",
            Redactor.redactData(
                payloadMap.getOrDefault("remediation_result", Map.of()),
                1024,
                8,
                80
            )
        );
        safe.put(
            "operator_guidance",
            boundedText(
                payloadMap.getOrDefault("operator_guidance", ""),
                4000
            )
        );
        safe.put(
            "diagnostic_context",
            Redactor.redactData(
                payloadMap.getOrDefault("diagnostic_context", Map.of()),
                1024,
                8,
                80
            )
        );
        safe.put(
            "knowledge",
            Redactor.redactData(
                payloadMap.getOrDefault("knowledge", List.of()),
                1024,
                8,
                20
            )
        );
        var serialized = CODEC.write(safe)
            .getBytes(StandardCharsets.UTF_8);
        if (serialized.length > MAX_AI_INPUT_BYTES) {
            throw new ApiError(
                ErrorCode.VALIDATION_ERROR,
                "AI input exceeds maximum size",
                Map.of("max_bytes", MAX_AI_INPUT_BYTES)
            );
        }
        return safe;
    }

    private static String boundedText(Object value, int limit) {
        if (value == null) {
            return "";
        }
        String text;
        if (value instanceof Map<?, ?> || value instanceof List<?>) {
            var redacted = Redactor.redactData(value, limit, 8, 100);
            text = CODEC.write(redacted);
        } else {
            text = Redactor.redactText(value, limit);
        }
        var encoded = text.getBytes(StandardCharsets.UTF_8);
        if (encoded.length <= limit) {
            return text;
        }
        int prefixLimit = Math.max(0, limit - 3);
        return truncateUtf8(text, prefixLimit) + "...";
    }

    private static String truncateUtf8(String text, int maxBytes) {
        var bytes = text.getBytes(StandardCharsets.UTF_8);
        if (bytes.length <= maxBytes) {
            return text;
        }
        try {
            var decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.IGNORE)
                .onUnmappableCharacter(CodingErrorAction.IGNORE);
            return decoder.decode(
                ByteBuffer.wrap(bytes, 0, maxBytes)
            ).toString();
        } catch (java.nio.charset.CharacterCodingException exception) {
            throw new IllegalStateException(
                "UTF-8 truncation failed",
                exception
            );
        }
    }

    private static String truncateCodePoints(String text, int max) {
        if (text.codePointCount(0, text.length()) <= max) {
            return text;
        }
        int end = text.offsetByCodePoints(0, max);
        return text.substring(0, end);
    }
}
