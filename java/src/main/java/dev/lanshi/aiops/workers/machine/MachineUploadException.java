package dev.lanshi.aiops.workers.machine;

/**
 * Incident API rejection or invalid response for machine uploads.
 */
public final class MachineUploadException extends RuntimeException {

    private final String code;
    private final Integer statusCode;

    public MachineUploadException(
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
