package dev.lanshi.aiops.workers.triage;

/**
 * Incident API failure raised by the triage worker client.
 */
public final class TriageApiError extends RuntimeException {

    private final String code;
    private final Integer statusCode;

    public TriageApiError(String code, String message) {
        this(code, message, null);
    }

    public TriageApiError(
        String code,
        String message,
        Integer statusCode
    ) {
        super(message);
        this.code = code;
        this.statusCode = statusCode;
    }

    public String code() {
        return code;
    }

    public String message() {
        return getMessage();
    }

    public Integer statusCode() {
        return statusCode;
    }
}
