package dev.lanshi.aiops.interfaces.http;

import dev.lanshi.aiops.application.identity.Principal;
import dev.lanshi.aiops.application.identity.UserService;
import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.security.CallbackSigner;
import jakarta.servlet.http.HttpServletRequest;
import java.util.List;
import org.springframework.stereotype.Component;

/**
 * Authenticates service API tokens for the Incident API.
 */
@Component
public final class RequestAuthenticator {

    public static final String SESSION_COOKIE_NAME = "aiops_admin_session";

    private final Settings settings;
    private final UserService userService;

    public RequestAuthenticator(Settings settings, UserService userService) {
        this.settings = settings;
        this.userService = userService;
    }

    public Principal authenticate(HttpServletRequest request) {
        var expected = settings.apiToken();
        var provided = extractBearer(
            request.getHeader("Authorization"),
            request.getHeader("X-API-Key")
        );
        if (expected != null
            && !expected.isEmpty()
            && provided != null
            && CallbackSigner.constantTimeEqual(provided, expected)) {
            return new Principal(
                "service",
                "admin",
                "service_token",
                null,
                null,
                "deployment service token",
                List.of()
            );
        }
        if (provided != null) {
            var principal = userService.authenticateToken(provided);
            if (principal.isPresent()) {
                return principal.get();
            }
            if (expected == null || expected.isEmpty()) {
                throw new ApiError(
                    ErrorCode.AUTH_NOT_CONFIGURED,
                    "Incident API authentication token is not configured"
                );
            }
            throw new ApiError(
                ErrorCode.UNAUTHENTICATED,
                "Missing or invalid API token"
            );
        }
        var cookieToken = cookieValue(request, SESSION_COOKIE_NAME);
        if (
            cookieToken != null
                && !cookieToken.isEmpty()
                && settings.adminUsername() != null
                && !settings.adminUsername().isEmpty()
                && settings.adminPasswordHash() != null
                && !settings.adminPasswordHash().isEmpty()
        ) {
            var principal = userService.authenticateSession(
                cookieToken,
                settings.adminUsername()
            );
            if (principal.isPresent()) {
                return principal.get();
            }
        }
        if (expected == null || expected.isEmpty()) {
            throw new ApiError(
                ErrorCode.AUTH_NOT_CONFIGURED,
                "Incident API authentication token is not configured"
            );
        }
        throw new ApiError(
            ErrorCode.UNAUTHENTICATED,
            "Missing or invalid API token"
        );
    }

    public void authenticateWebhook(HttpServletRequest request) {
        var expected = settings.effectiveWebhookToken();
        if (expected == null || expected.isEmpty()) {
            throw new ApiError(
                ErrorCode.AUTH_NOT_CONFIGURED,
                "Webhook authentication token is not configured"
            );
        }
        var provided = request.getHeader("X-AIOPS-Webhook-Token");
        if (provided == null || provided.isBlank()) {
            provided = request.getHeader("X-Webhook-Token");
        }
        if (provided == null || provided.isBlank()) {
            provided = extractBearer(
                request.getHeader("Authorization"),
                null
            );
        }
        if (
            provided == null
                || !CallbackSigner.constantTimeEqual(provided, expected)
        ) {
            throw new ApiError(
                ErrorCode.UNAUTHENTICATED,
                "Missing or invalid webhook token"
            );
        }
    }

    static String extractBearer(String authorization, String apiKey) {
        if (apiKey != null && !apiKey.isBlank()) {
            return apiKey.strip();
        }
        if (authorization != null) {
            var text = authorization.strip();
            if (text.toLowerCase().startsWith("bearer ")) {
                var token = text.substring(7).strip();
                return token.isEmpty() ? null : token;
            }
        }
        return null;
    }

    static String cookieValue(HttpServletRequest request, String name) {
        var cookies = request.getCookies();
        if (cookies != null) {
            for (var cookie : cookies) {
                if (name.equals(cookie.getName())) {
                    return cookie.getValue();
                }
            }
        }
        var header = request.getHeader("Cookie");
        if (header != null && !header.isBlank()) {
            for (var part : header.split(";")) {
                var trimmed = part.strip();
                int separator = trimmed.indexOf('=');
                if (separator <= 0) {
                    continue;
                }
                if (name.equals(trimmed.substring(0, separator).strip())) {
                    return trimmed.substring(separator + 1).strip();
                }
            }
        }
        return null;
    }
}
