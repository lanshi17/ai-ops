package dev.lanshi.aiops.infrastructure.script;

/**
 * One fnmatch path pattern with its explicit disposition category and reason.
 */
public record InventoryPolicyRule(
    String pattern,
    String category,
    String reason
) {}
