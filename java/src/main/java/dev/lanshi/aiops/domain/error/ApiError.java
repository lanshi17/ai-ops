package dev.lanshi.aiops.domain.error;

import java.util.Objects;

/**
 * Application error carrying a stable code, HTTP status and optional details.
 */
public final class ApiError extends RuntimeException {

    private final ErrorCode code;
    private final int statusCode;
    private final transient Object details;

    public ApiError(ErrorCode code, String message) {
        this(code, message, null);
    }

    public ApiError(ErrorCode code, String message, Object details) {
        super(Objects.requireNonNull(message, "message"));
        this.code = Objects.requireNonNull(code, "code");
        this.statusCode = code.httpStatus();
        this.details = details;
    }

    public ErrorCode code() {
        return code;
    }

    public int statusCode() {
        return statusCode;
    }

    public Object details() {
        return details;
    }

    public ErrorPayload payload(String requestId) {
        return new ErrorPayload(code.name(), getMessage(), requestId, details);
    }
}
