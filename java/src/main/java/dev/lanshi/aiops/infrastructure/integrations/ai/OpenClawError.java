package dev.lanshi.aiops.infrastructure.integrations.ai;

/**
 * Stable AI upstream/response error carried across AI adapters.
 */
public final class OpenClawError extends RuntimeException {

    private final String code;
    private final Integer upstreamStatus;
    private final boolean retryable;

    public OpenClawError(String code, String message) {
        this(code, message, null, false);
    }

    public OpenClawError(
        String code,
        String message,
        Integer upstreamStatus,
        boolean retryable
    ) {
        super(message);
        this.code = code;
        this.upstreamStatus = upstreamStatus;
        this.retryable = retryable;
    }

    public String code() {
        return code;
    }

    public String message() {
        return getMessage();
    }

    public Integer upstreamStatus() {
        return upstreamStatus;
    }

    public boolean retryable() {
        return retryable;
    }
}
