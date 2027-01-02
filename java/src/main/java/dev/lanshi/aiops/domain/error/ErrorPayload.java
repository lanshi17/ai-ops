package dev.lanshi.aiops.domain.error;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Wire representation of an API error body.
 */
public record ErrorPayload(String code, String message, String requestId, Object details) {

    public Map<String, Object> toMap() {
        var body = new LinkedHashMap<String, Object>();
        body.put("code", code);
        body.put("message", message);
        body.put("request_id", requestId);
        if (details != null) {
            body.put("details", details);
        }
        return body;
    }
}
