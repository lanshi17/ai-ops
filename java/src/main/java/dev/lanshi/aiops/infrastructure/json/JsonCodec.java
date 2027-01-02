package dev.lanshi.aiops.infrastructure.json;

import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.stereotype.Component;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

/**
 * JSON serialization for persisted JSON columns and idempotency payloads.
 */
@Component
public final class JsonCodec {

    private static final TypeReference<LinkedHashMap<String, Object>> MAP_TYPE =
        new TypeReference<>() {};

    private final JsonMapper mapper;

    public JsonCodec(JsonMapper mapper) {
        this.mapper = mapper;
    }

    public String write(Object value) {
        return mapper.writeValueAsString(value);
    }

    public String writeOrNull(Object value) {
        return value == null ? null : write(value);
    }

    public Map<String, Object> readMap(String json) {
        if (json == null || json.isBlank()) {
            return null;
        }
        return mapper.readValue(json, MAP_TYPE);
    }

    public Object readValue(String json) {
        if (json == null || json.isBlank()) {
            return null;
        }
        return mapper.readValue(json, Object.class);
    }

    public Map<String, Object> toMap(Object value) {
        if (value == null) {
            return null;
        }
        return mapper.convertValue(value, MAP_TYPE);
    }

    public Object parse(String json) {
        return mapper.readValue(json, Object.class);
    }

    public <T> T convert(Object value, Class<T> type) {
        return mapper.convertValue(value, type);
    }
}
