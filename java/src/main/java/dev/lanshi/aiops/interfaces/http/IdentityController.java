package dev.lanshi.aiops.interfaces.http;

import dev.lanshi.aiops.application.identity.RolePolicy;
import dev.lanshi.aiops.application.identity.UserService;
import dev.lanshi.aiops.contracts.AdminLoginRequest;
import dev.lanshi.aiops.contracts.TokenCreate;
import dev.lanshi.aiops.contracts.UserCreate;
import dev.lanshi.aiops.contracts.UserUpdate;
import dev.lanshi.aiops.contracts.ValidationException;
import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import dev.lanshi.aiops.domain.time.Timestamps;
import dev.lanshi.aiops.infrastructure.config.Settings;
import jakarta.servlet.http.HttpServletRequest;
import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Identity, user administration and API token endpoints.
 */
@RestController
public final class IdentityController {

    private final RequestAuthenticator authenticator;
    private final UserService userService;
    private final Settings settings;

    public IdentityController(
        Settings settings,
        RequestAuthenticator authenticator,
        UserService userService
    ) {
        this.settings = settings;
        this.authenticator = authenticator;
        this.userService = userService;
    }

    @PostMapping("/api/v1/auth/login")
    public ResponseEntity<Map<String, Object>> adminLogin(
        @RequestBody AdminLoginRequest payload,
        HttpServletRequest request
    ) {
        if (
            settings.adminUsername() == null
                || settings.adminUsername().isEmpty()
                || settings.adminPasswordHash() == null
                || settings.adminPasswordHash().isEmpty()
        ) {
            throw new ApiError(
                ErrorCode.AUTH_NOT_CONFIGURED,
                "Dashboard administrator login is not configured"
            );
        }
        var requestId = RequestIdResolver.fromRequest(request);
        var result = userService.loginAdmin(
            payload.username(),
            payload.password(),
            settings.adminUsername(),
            settings.sessionTtlSeconds(),
            requestId
        );
        var body = result.principal().toDict();
        body.put("expires_at", Timestamps.isoformatZ(result.expiresAt()));
        return ResponseEntity.ok()
            .contentType(MediaType.APPLICATION_JSON)
            .header(
                "Set-Cookie",
                sessionCookie(
                    result.sessionToken(),
                    settings.sessionTtlSeconds(),
                    requestIsHttps(request)
                )
            )
            .header("Cache-Control", "no-store")
            .body(body);
    }

    @PostMapping("/api/v1/auth/logout")
    public ResponseEntity<Map<String, Object>> adminLogout(
        HttpServletRequest request
    ) {
        var cookieToken = RequestAuthenticator.cookieValue(
            request,
            RequestAuthenticator.SESSION_COOKIE_NAME
        );
        if (cookieToken != null && !cookieToken.isEmpty()) {
            userService.revokeSession(
                cookieToken,
                RequestIdResolver.fromRequest(request)
            );
        }
        return ResponseEntity.ok()
            .contentType(MediaType.APPLICATION_JSON)
            .header(
                "Set-Cookie",
                sessionCookie(
                    "",
                    0,
                    requestIsHttps(request)
                )
            )
            .header("Cache-Control", "no-store")
            .body(Map.of("ok", true));
    }

    @GetMapping("/api/v1/auth/whoami")
    public ResponseEntity<Map<String, Object>> whoami(
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        return ResponseEntity.ok()
            .header("Cache-Control", "no-store")
            .body(principal.toDict());
    }

    @PostMapping("/api/v1/users")
    public Map<String, Object> createUser(
        @RequestBody UserCreate payload,
        HttpServletRequest request
    ) {
        var principal = requireAdmin(request);
        return userService.createUser(
            payload,
            principal,
            RequestIdResolver.fromRequest(request)
        );
    }

    @GetMapping("/api/v1/users")
    public Map<String, Object> listUsers(
        @RequestParam(defaultValue = "50") int limit,
        @RequestParam(defaultValue = "0") int offset,
        HttpServletRequest request
    ) {
        requireAdmin(request);
        if (limit < 1 || limit > 200) {
            throw new ValidationException(
                "limit",
                "Input should be between 1 and 200",
                "greater_than_equal"
            );
        }
        if (offset < 0) {
            throw new ValidationException(
                "offset",
                "Input should be greater than or equal to 0",
                "greater_than_equal"
            );
        }
        return userService.listUsers(limit, offset);
    }

    @GetMapping("/api/v1/users/{userId}")
    public Map<String, Object> getUser(
        @PathVariable String userId,
        HttpServletRequest request
    ) {
        requireAdmin(request);
        return userService.getUser(userId);
    }

    @PatchMapping("/api/v1/users/{userId}")
    public Map<String, Object> updateUser(
        @PathVariable String userId,
        @RequestBody UserUpdate payload,
        HttpServletRequest request
    ) {
        var principal = requireAdmin(request);
        return userService.updateUser(
            userId,
            payload,
            principal,
            RequestIdResolver.fromRequest(request)
        );
    }

    @GetMapping("/api/v1/users/{userId}/tokens")
    public Map<String, Object> listTokens(
        @PathVariable String userId,
        HttpServletRequest request
    ) {
        requireAdmin(request);
        return userService.listTokens(userId);
    }

    @PostMapping("/api/v1/users/{userId}/tokens")
    public Map<String, Object> createToken(
        @PathVariable String userId,
        @RequestBody TokenCreate payload,
        HttpServletRequest request
    ) {
        var principal = requireAdmin(request);
        return userService.createToken(
            userId,
            payload,
            principal,
            RequestIdResolver.fromRequest(request)
        );
    }

    @DeleteMapping("/api/v1/users/{userId}/tokens/{tokenId}")
    public Map<String, Object> revokeToken(
        @PathVariable String userId,
        @PathVariable String tokenId,
        HttpServletRequest request
    ) {
        var principal = requireAdmin(request);
        return userService.revokeToken(
            userId,
            tokenId,
            principal,
            RequestIdResolver.fromRequest(request)
        );
    }

    private dev.lanshi.aiops.application.identity.Principal requireAdmin(
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        RolePolicy.requireRole(principal, "admin");
        return principal;
    }

    private static String sessionCookie(
        String token,
        int maxAge,
        boolean secure
    ) {
        var cookie = new StringBuilder();
        cookie.append(RequestAuthenticator.SESSION_COOKIE_NAME)
            .append('=')
            .append(token)
            .append("; Max-Age=")
            .append(maxAge)
            .append("; Path=/; HttpOnly; SameSite=lax");
        if (secure) {
            cookie.append("; Secure");
        }
        return cookie.toString();
    }

    private static boolean requestIsHttps(HttpServletRequest request) {
        if (request.isSecure()) {
            return true;
        }
        var forwarded = request.getHeader("X-Forwarded-Proto");
        if (forwarded == null) {
            return false;
        }
        var first = forwarded.split(",", 2)[0].strip().toLowerCase();
        return first.equals("https");
    }
}
