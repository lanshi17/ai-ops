package dev.lanshi.aiops.infrastructure.execution.runners;

/**
 * Minimal deployment identity returned after a Kubernetes patch operation.
 */
public record DeploymentDescriptor(String name) {}
