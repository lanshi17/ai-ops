package dev.lanshi.aiops.interfaces.http;

import dev.lanshi.aiops.application.identity.RolePolicy;
import dev.lanshi.aiops.application.incident.IncidentService;
import dev.lanshi.aiops.application.knowledge.KnowledgeService;
import dev.lanshi.aiops.contracts.KnowledgeEntryCreate;
import dev.lanshi.aiops.contracts.ValidationException;
import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import jakarta.servlet.http.HttpServletRequest;
import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Knowledge base and incident postmortem HTTP endpoints.
 */
@RestController
public final class KnowledgeController {

    private final KnowledgeService knowledgeService;
    private final IncidentService incidentService;
    private final RequestAuthenticator authenticator;

    public KnowledgeController(
        KnowledgeService knowledgeService,
        IncidentService incidentService,
        RequestAuthenticator authenticator
    ) {
        this.knowledgeService = knowledgeService;
        this.incidentService = incidentService;
        this.authenticator = authenticator;
    }

    @PostMapping("/api/v1/knowledge")
    public ResponseEntity<Map<String, Object>> create(
        @RequestBody KnowledgeEntryCreate payload,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        RolePolicy.requireRole(principal, "operator");
        return ResponseEntity.status(201).body(
            knowledgeService.createEntry(
                payload,
                principal.username()
            )
        );
    }

    @GetMapping("/api/v1/knowledge")
    public Map<String, Object> list(
        @RequestParam(required = false) String service,
        @RequestParam(name = "alert_name", required = false)
        String alertName,
        @RequestParam(required = false) String status,
        @RequestParam(required = false) String kind,
        @RequestParam(defaultValue = "50") int limit,
        @RequestParam(defaultValue = "0") int offset,
        HttpServletRequest request
    ) {
        authenticator.authenticate(request);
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
        return knowledgeService.list(
            blankToNull(service),
            blankToNull(alertName),
            blankToNull(status),
            blankToNull(kind),
            limit,
            offset
        );
    }

    @GetMapping("/api/v1/knowledge/{entryId}")
    public Map<String, Object> get(
        @PathVariable String entryId,
        HttpServletRequest request
    ) {
        authenticator.authenticate(request);
        return knowledgeService.get(entryId);
    }

    @PostMapping("/api/v1/knowledge/{entryId}/approve")
    public Map<String, Object> approve(
        @PathVariable String entryId,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        RolePolicy.requireRole(principal, "admin");
        return knowledgeService.approve(
            entryId,
            principal.username()
        );
    }

    @PostMapping("/api/v1/incidents/{incidentId}/postmortem")
    public ResponseEntity<Map<String, Object>> postmortem(
        @PathVariable String incidentId,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        RolePolicy.requireRole(principal, "operator");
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
        var result = knowledgeService.generatePostmortem(
            incidentId,
            principal.username()
        );
        return ResponseEntity.status(
            Boolean.TRUE.equals(result.get("idempotent")) ? 200 : 201
        ).body(result);
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value;
    }
}
