package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.regex.Pattern;

/**
 * Request model for binding an outbound Feishu thread message to an incident.
 */
public record FeishuThreadBindRequest(
    @JsonProperty("chat_id") String chatId,
    @JsonProperty("message_id") String messageId
) {

    private static final Pattern ID_PATTERN = Pattern.compile(
        "^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$"
    );

    public FeishuThreadBindRequest {
        chatId = validate("chat_id", chatId);
        messageId = validate("message_id", messageId);
    }

    private static String validate(String field, String value) {
        if (value == null) {
            throw new ValidationException(
                field,
                field + " must be between 1 and 128 characters",
                "value_error"
            );
        }
        var text = value.strip();
        if (text.isEmpty() || text.length() > 128) {
            throw new ValidationException(
                field,
                field + " must be between 1 and 128 characters",
                "value_error"
            );
        }
        if (
            text.codePoints().anyMatch(codePoint ->
                Character.isWhitespace(codePoint)
                    || codePoint < 32
                    || codePoint == 127
            )
        ) {
            throw new ValidationException(
                field,
                field
                    + " must not contain whitespace or control characters",
                "value_error"
            );
        }
        if (!ID_PATTERN.matcher(text).matches()) {
            throw new ValidationException(
                field,
                field + " has invalid format",
                "value_error"
            );
        }
        return text;
    }
}
