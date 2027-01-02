package dev.lanshi.aiops.infrastructure.execution.registry;

import dev.lanshi.aiops.infrastructure.execution.action_wrapper.ActionContext;
import java.util.Map;

/**
 * Executes one registered Action with a validated context.
 */
@FunctionalInterface
public interface ActionHandler {

    Map<String, Object> handle(ActionContext context);
}
