package dev.lanshi.aiops.interfaces.http;

import dev.lanshi.aiops.application.changes.ChangeService;
import dev.lanshi.aiops.application.identity.RolePolicy;
import dev.lanshi.aiops.application.incident.IncidentService;
import dev.lanshi.aiops.contracts.ChangeRecordCreate;
import dev.lanshi.aiops.contracts.ValidationException;
import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import dev.lanshi.aiops.domain.time.Timestamps;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Change recording and incident correlation HTTP endpoints.
 */
@RestController
public final class ChangesController {

    private final ChangeService changeService;
    private final IncidentService incidentService;
    private final RequestAuthenticator authenticator;

    public ChangesController(
        ChangeService changeService,
        IncidentService incidentService,
        RequestAuthenticator authenticator
    ) {
        this.changeService = changeService;
        this.incidentService = incidentService;
        this.authenticator = authenticator;
    }

    @PostMapping("/api/v1/changes")
    public ResponseEntity<Map<String, Object>> create(
        @RequestBody ChangeRecordCreate payload,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        RolePolicy.requireRole(principal, "operator");
        if (
            payload.machineId() != null
                && !payload.machineId().isEmpty()
        ) {
            RolePolicy.requireMachineAccess(
                principal,
                payload.machineId()
            );
        }
        return ResponseEntity.status(201).body(
            changeService.create(payload, principal.username())
        );
    }

    @GetMapping("/api/v1/changes")
    @SuppressWarnings("unchecked")
    public Map<String, Object> list(
        @RequestParam(name = "machine_id", required = false)
        String machineId,
        @RequestParam(required = false) String service,
        @RequestParam(required = false) String source,
        @RequestParam(name = "from", required = false) String from,
        @RequestParam(name = "to", required = false) String to,
        @RequestParam(defaultValue = "100") int limit,
        @RequestParam(defaultValue = "0") int offset,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        if (machineId != null && !machineId.isBlank()) {
            RolePolicy.requireMachineAccess(principal, machineId);
        }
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
        var result = changeService.list(
            blankToNull(machineId),
            blankToNull(service),
            blankToNull(source),
            parseInstant(from, "from"),
            parseInstant(to, "to"),
            limit,
            offset
        );
        var scope = RolePolicy.machineScope(principal);
        if (scope != null) {
            var filtered = new ArrayList<Map<String, Object>>();
            for (var item : (List<Map<String, Object>>) result.get(
                "items"
            )) {
                var itemMachine = item.get("machine_id");
                if (
                    itemMachine == null
                        || scope.contains(String.valueOf(itemMachine))
                ) {
                    filtered.add(item);
                }
            }
            var scoped = new LinkedHashMap<>(result);
            scoped.put("items", filtered);
            return scoped;
        }
        return result;
    }

    @GetMapping("/api/v1/incidents/{incidentId}/changes")
    public Map<String, Object> related(
        @PathVariable String incidentId,
        @RequestParam(name = "window_minutes", defaultValue = "30")
        int windowMinutes,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        var incident = incidentService.getIncident(incidentId);
        var scope = RolePolicy.machineScope(principal);
        if (
            scope != null
                && !scope.contains(
                    String.valueOf(incident.get("machine_id"))
                )
        ) {
            throw new ApiError(
                ErrorCode.FORBIDDEN,
                "Incident is outside the user's machine scope",
                Map.of("incident_id", incidentId)
            );
        }
        if (windowMinutes < 1 || windowMinutes > 1440) {
            throw new ValidationException(
                "window_minutes",
                "Input should be between 1 and 1440",
                "greater_than_equal"
            );
        }
        return changeService.relatedChanges(
            incidentId,
            windowMinutes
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
