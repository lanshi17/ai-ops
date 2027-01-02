package dev.lanshi.aiops.contracts;

/**
 * One request-validation violation, serialized into the API error details.
 */
public record FieldViolation(String path, String reason, String type) {}
