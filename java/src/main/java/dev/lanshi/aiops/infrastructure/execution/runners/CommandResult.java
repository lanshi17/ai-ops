package dev.lanshi.aiops.infrastructure.execution.runners;

/**
 * Completed command or remote command result.
 */
public record CommandResult(
    int exitCode,
    String stdout,
    String stderr
) {}
