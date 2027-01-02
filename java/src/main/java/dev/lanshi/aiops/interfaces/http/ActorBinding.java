package dev.lanshi.aiops.interfaces.http;

import dev.lanshi.aiops.application.identity.Principal;
import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import java.util.Map;

/**
 * Binds request actor fields to the authenticated principal identity.
 */
final class ActorBinding {

    private ActorBinding() {}

    static String bind(
        Principal principal,
        String value,
        String field,
        boolean systemDefault,
        String defaultActor
    ) {
        if (
            "user_token".equals(principal.authMethod())
                || "admin_session".equals(principal.authMethod())
        ) {
            if (value != null) {
                boolean allowedSystem = systemDefault && value.equals("system");
                if (!value.equals(principal.username()) && !allowedSystem) {
                    throw new ApiError(
                        ErrorCode.FORBIDDEN,
                        field + " must match the authenticated user",
                        Map.of("authenticated_user", principal.username())
                    );
                }
            }
            return principal.username();
        }
        if (value == null && defaultActor != null) {
            return defaultActor;
        }
        return value;
    }
}
