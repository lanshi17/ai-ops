package dev.lanshi.aiops.infrastructure.execution.registry;

import dev.lanshi.aiops.infrastructure.execution.action_wrapper.ActionContext;

/**
 * Optional post-action health verification; returns a status map or boolean.
 */
@FunctionalInterface
public interface ActionHealthCheck {

    Object check(ActionContext context);
}
