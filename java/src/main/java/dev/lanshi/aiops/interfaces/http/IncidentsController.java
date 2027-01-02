package dev.lanshi.aiops.interfaces.http;

import dev.lanshi.aiops.application.identity.Principal;
import dev.lanshi.aiops.application.identity.RolePolicy;
import dev.lanshi.aiops.application.incident.IncidentService;
import dev.lanshi.aiops.contracts.AckRequest;
import dev.lanshi.aiops.contracts.ApprovalCreateRequest;
import dev.lanshi.aiops.contracts.ApproveRequest;
import dev.lanshi.aiops.contracts.BindNotificationActionRequest;
import dev.lanshi.aiops.contracts.ExecutionReport;
import dev.lanshi.aiops.contracts.FeishuThreadBindRequest;
import dev.lanshi.aiops.contracts.HealthCheckReport;
import dev.lanshi.aiops.contracts.IncidentCreate;
import dev.lanshi.aiops.contracts.RejectRequest;
import dev.lanshi.aiops.contracts.ResolveRequest;
import dev.lanshi.aiops.contracts.TriageGuidanceRequest;
import dev.lanshi.aiops.contracts.TransitionRequest;
import dev.lanshi.aiops.contracts.ValidationException;
import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import dev.lanshi.aiops.domain.time.Timestamps;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Incident lifecycle HTTP endpoints (contract v1).
 */
@RestController
@RequestMapping("/api/v1/incidents")
public final class IncidentsController {

    private final IncidentService incidentService;
    private final RequestAuthenticator authenticator;

    public IncidentsController(
        IncidentService incidentService,
        RequestAuthenticator authenticator
    ) {
        this.incidentService = incidentService;
        this.authenticator = authenticator;
    }

    @PostMapping
    public ResponseEntity<Map<String, Object>> createIncident(
        @RequestBody IncidentCreate payload,
        HttpServletRequest request
    ) {
        var principal = requireOperator(request);
        var allowedMachines = RolePolicy.machineScope(principal);
        var result = incidentService.createIncident(
            payload,
            RequestIdResolver.fromRequest(request),
            allowedMachines
        );
        return ResponseEntity.status(result.statusCode()).body(result.body());
    }

    @GetMapping
    public Map<String, Object> listIncidents(
        @RequestParam(required = false) String service,
        @RequestParam(required = false) String severity,
        @RequestParam(required = false) String status,
        @RequestParam(required = false) String fingerprint,
        @RequestParam(required = false) String source,
        @RequestParam(name = "machine_id", required = false) String machineId,
        @RequestParam(name = "from", required = false) String from,
        @RequestParam(name = "to", required = false) String to,
        @RequestParam(required = false) String start,
        @RequestParam(required = false) String end,
        @RequestParam(defaultValue = "50") int limit,
        @RequestParam(defaultValue = "0") int offset,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        var scope = RolePolicy.machineScope(principal);
        if (machineId != null
            && !machineId.isEmpty()
            && scope != null
            && !scope.contains(machineId)) {
            throw new ApiError(
                ErrorCode.FORBIDDEN,
                "Machine is outside the user's machine scope",
                Map.of("machine_id", machineId)
            );
        }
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
        var fromTime = parseInstant(from != null ? from : start, "from");
        var toTime = parseInstant(to != null ? to : end, "to");
        return incidentService.listIncidents(
            blankToNull(service),
            blankToNull(severity),
            blankToNull(status),
            blankToNull(fingerprint),
            blankToNull(source),
            blankToNull(machineId),
            scope,
            fromTime,
            toTime,
            limit,
            offset
        );
    }

    @GetMapping("/{incidentId}")
    public Map<String, Object> getIncident(
        @PathVariable String incidentId,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        return scopedIncident(principal, incidentId);
    }

    @GetMapping("/{incidentId}/timeline")
    public Map<String, Object> timeline(
        @PathVariable String incidentId,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        scopedIncident(principal, incidentId);
        return incidentService.getTimeline(incidentId);
    }

    @GetMapping("/{incidentId}/approvals")
    public Map<String, Object> approvals(
        @PathVariable String incidentId,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        scopedIncident(principal, incidentId);
        return incidentService.getApprovals(incidentId);
    }

    @PostMapping("/{incidentId}/ack")
    public Map<String, Object> ack(
        @PathVariable String incidentId,
        @RequestBody AckRequest payload,
        HttpServletRequest request
    ) {
        var principal = requireOperator(request);
        scopedIncident(principal, incidentId);
        var actor = ActorBinding.bind(
            principal,
            payload.operator(),
            "operator",
            false,
            "service"
        );
        var bound = new AckRequest(payload.requestId(), actor, payload.note());
        return incidentService.ackIncident(incidentId, bound);
    }

    @PostMapping("/{incidentId}/resolve")
    public Map<String, Object> resolve(
        @PathVariable String incidentId,
        @RequestBody ResolveRequest payload,
        HttpServletRequest request
    ) {
        var principal = requireOperator(request);
        scopedIncident(principal, incidentId);
        var actor = ActorBinding.bind(
            principal,
            payload.operator(),
            "operator",
            false,
            "service"
        );
        var bound = new ResolveRequest(
            payload.requestId(),
            actor,
            payload.resolution(),
            payload.healthCheck(),
            payload.manualClose(),
            payload.note()
        );
        return incidentService.resolveIncident(incidentId, bound);
    }

    @PostMapping("/{incidentId}/transition")
    public Map<String, Object> transition(
        @PathVariable String incidentId,
        @RequestBody TransitionRequest payload,
        HttpServletRequest request
    ) {
        var principal = requireOperator(request);
        scopedIncident(principal, incidentId);
        var bound = new TransitionRequest(
            payload.targetStatus(),
            ActorBinding.bind(
                principal,
                payload.operator(),
                "operator",
                true,
                null
            ),
            payload.requestId(),
            payload.details(),
            payload.eventType(),
            payload.approvalId(),
            payload.proposedAction(),
            payload.approvedParamsHash(),
            payload.approvedParams(),
            payload.approvalExpiresAt(),
            payload.reason()
        );
        return incidentService.transitionIncident(incidentId, bound);
    }

    @PostMapping("/{incidentId}/execution")
    public Map<String, Object> recordExecution(
        @PathVariable String incidentId,
        @RequestBody ExecutionReport payload,
        HttpServletRequest request
    ) {
        var principal = requireOperator(request);
        scopedIncident(principal, incidentId);
        var bound = new ExecutionReport(
            payload.requestId(),
            payload.action(),
            payload.target(),
            payload.success(),
            payload.exitCode(),
            payload.result(),
            payload.error(),
            payload.durationMs(),
            ActorBinding.bind(
                principal,
                payload.operator(),
                "operator",
                true,
                null
            )
        );
        return incidentService.recordExecution(incidentId, bound);
    }

    @PostMapping("/{incidentId}/health-check")
    public Map<String, Object> recordHealthCheck(
        @PathVariable String incidentId,
        @RequestBody HealthCheckReport payload,
        HttpServletRequest request
    ) {
        var principal = requireOperator(request);
        scopedIncident(principal, incidentId);
        var bound = new HealthCheckReport(
            payload.requestId(),
            payload.action(),
            payload.success(),
            payload.result(),
            payload.error(),
            ActorBinding.bind(
                principal,
                payload.operator(),
                "operator",
                true,
                null
            )
        );
        return incidentService.recordHealthCheck(incidentId, bound);
    }

    @PostMapping("/{incidentId}/approve")
    public Map<String, Object> approve(
        @PathVariable String incidentId,
        @RequestBody ApproveRequest payload,
        HttpServletRequest request
    ) {
        var principal = requireOperator(request);
        scopedIncident(principal, incidentId);
        var boundOperator = ActorBinding.bind(
            principal,
            payload.operator(),
            "operator",
            false,
            null
        );
        var boundApprovedBy = ActorBinding.bind(
            principal,
            payload.approvedBy(),
            "approved_by",
            false,
            null
        );
        var actor = boundOperator != null && !boundOperator.isEmpty()
            ? boundOperator
            : boundApprovedBy != null && !boundApprovedBy.isEmpty()
                ? boundApprovedBy
                : "";
        var bound = new ApproveRequest(
            payload.approvalId(),
            payload.approvedAction(),
            payload.approvedParamsHash(),
            payload.approvedParams(),
            actor.isEmpty() ? "service" : boundOperator,
            boundApprovedBy,
            payload.expiresAt(),
            payload.reason()
        );
        return incidentService.approveIncident(incidentId, bound);
    }

    @PostMapping("/{incidentId}/reject")
    public Map<String, Object> reject(
        @PathVariable String incidentId,
        @RequestBody RejectRequest payload,
        HttpServletRequest request
    ) {
        var principal = requireOperator(request);
        scopedIncident(principal, incidentId);
        var boundOperator = ActorBinding.bind(
            principal,
            payload.operator(),
            "operator",
            false,
            null
        );
        var boundApprovedBy = ActorBinding.bind(
            principal,
            payload.approvedBy(),
            "approved_by",
            false,
            null
        );
        var actor = boundOperator != null && !boundOperator.isEmpty()
            ? boundOperator
            : boundApprovedBy != null && !boundApprovedBy.isEmpty()
                ? boundApprovedBy
                : "";
        var bound = new RejectRequest(
            payload.approvalId(),
            actor.isEmpty() ? "service" : boundOperator,
            boundApprovedBy,
            payload.reason(),
            payload.approvedAction(),
            payload.approvedParamsHash()
        );
        return incidentService.rejectIncident(incidentId, bound);
    }

    @PostMapping("/{incidentId}/ai-diagnosis")
    public Map<String, Object> recordAiDiagnosis(
        @PathVariable String incidentId,
        @RequestBody Map<String, Object> payload,
        HttpServletRequest request
    ) {
        var principal = requireOperator(request);
        scopedIncident(principal, incidentId);
        return incidentService.recordAiDiagnosis(incidentId, payload);
    }

    @PostMapping("/{incidentId}/guidance")
    public Map<String, Object> provideTriageGuidance(
        @PathVariable String incidentId,
        @RequestBody TriageGuidanceRequest payload,
        HttpServletRequest request
    ) {
        var principal = requireOperator(request);
        scopedIncident(principal, incidentId);
        var bound = new TriageGuidanceRequest(
            payload.requestId(),
            ActorBinding.bind(
                principal,
                payload.operator(),
                "operator",
                false,
                "service"
            ),
            payload.guidance()
        );
        return incidentService.provideTriageGuidance(incidentId, bound);
    }

    @PostMapping("/{incidentId}/approval-requests")
    public Map<String, Object> createApprovalRequest(
        @PathVariable String incidentId,
        @RequestBody ApprovalCreateRequest payload,
        HttpServletRequest request
    ) {
        var principal = requireOperator(request);
        scopedIncident(principal, incidentId);
        return incidentService.createApprovalRequest(incidentId, payload);
    }

    @PostMapping("/{incidentId}/approval-actions")
    public Map<String, Object> bindNotificationAction(
        @PathVariable String incidentId,
        @RequestBody BindNotificationActionRequest payload,
        HttpServletRequest request
    ) {
        var principal = requireOperator(request);
        scopedIncident(principal, incidentId);
        return incidentService.bindNotificationAction(incidentId, payload);
    }

    @PostMapping("/{incidentId}/feishu-thread")
    public Map<String, Object> bindFeishuThread(
        @PathVariable String incidentId,
        @RequestBody FeishuThreadBindRequest payload,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        if (!"service_token".equals(principal.authMethod())) {
            throw new ApiError(
                ErrorCode.FORBIDDEN,
                "Service token is required"
            );
        }
        RolePolicy.requireRole(principal, "operator");
        scopedIncident(principal, incidentId);
        return incidentService.bindFeishuThread(incidentId, payload);
    }

    private Principal requireOperator(HttpServletRequest request) {
        var principal = authenticator.authenticate(request);
        RolePolicy.requireRole(principal, "operator");
        return principal;
    }

    private Map<String, Object> scopedIncident(
        Principal principal,
        String incidentId
    ) {
        var incident = incidentService.getIncident(incidentId);
        var scope = RolePolicy.machineScope(principal);
        if (scope != null && !scope.contains(incident.get("machine_id"))) {
            throw new ApiError(
                ErrorCode.FORBIDDEN,
                "Incident is outside the user's machine scope",
                Map.of("incident_id", incidentId)
            );
        }
        return incident;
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
