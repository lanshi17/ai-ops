package dev.lanshi.aiops.interfaces.http;

import dev.lanshi.aiops.application.identity.RolePolicy;
import dev.lanshi.aiops.application.identity.UserService;
import dev.lanshi.aiops.contracts.ValidationException;
import dev.lanshi.aiops.domain.time.Timestamps;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Instant;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Platform administration audit query endpoint.
 */
@RestController
public final class PlatformAuditController {

    private final RequestAuthenticator authenticator;
    private final UserService userService;

    public PlatformAuditController(
        RequestAuthenticator authenticator,
        UserService userService
    ) {
        this.authenticator = authenticator;
        this.userService = userService;
    }

    @GetMapping("/api/v1/audit/platform")
    public Map<String, Object> platformAuditEvents(
        @RequestParam(required = false) String actor,
        @RequestParam(required = false) String action,
        @RequestParam(name = "resource_type", required = false) String resourceType,
        @RequestParam(name = "resource_id", required = false) String resourceId,
        @RequestParam(name = "from", required = false) String from,
        @RequestParam(name = "to", required = false) String to,
        @RequestParam(defaultValue = "100") int limit,
        @RequestParam(defaultValue = "0") int offset,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        RolePolicy.requireRole(principal, "admin");
        if (limit < 1 || limit > 500) {
            throw new ValidationException(
                "limit",
                "Input should be between 1 and 500",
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
        return userService.listPlatformEvents(
            blankToNull(actor),
            blankToNull(action),
            blankToNull(resourceType),
            blankToNull(resourceId),
            parseInstant(from, "from"),
            parseInstant(to, "to"),
            limit,
            offset
        );
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value;
    }

    private static Instant parseInstant(String value, String field) {
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            return Timestamps.parseDatetime(value);
        } catch (IllegalArgumentException exception) {
            throw new ValidationException(
                field,
                "Input should be a valid datetime",
                "datetime_parsing"
            );
        }
    }
}
