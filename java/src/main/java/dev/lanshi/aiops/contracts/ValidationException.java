package dev.lanshi.aiops.contracts;

import java.util.List;

/**
 * Raised when an external request body violates a contract model.
 */
public final class ValidationException extends RuntimeException {

    private final List<FieldViolation> errors;

    public ValidationException(String path, String reason, String type) {
        this(List.of(new FieldViolation(path, reason, type)));
    }

    public ValidationException(List<FieldViolation> errors) {
        super("Request validation failed");
        if (errors == null || errors.isEmpty()) {
            throw new IllegalArgumentException("errors must not be empty");
        }
        this.errors = List.copyOf(errors);
    }

    public List<FieldViolation> errors() {
        return errors;
    }
}
