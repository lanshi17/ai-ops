package dev.lanshi.aiops.interfaces.http;

import dev.lanshi.aiops.application.identity.RolePolicy;
import dev.lanshi.aiops.application.incident.IncidentService;
import dev.lanshi.aiops.application.jobs.JobService;
import dev.lanshi.aiops.contracts.JobCancelRequest;
import dev.lanshi.aiops.contracts.JobClaimRequest;
import dev.lanshi.aiops.contracts.JobCompleteRequest;
import dev.lanshi.aiops.contracts.JobCreate;
import dev.lanshi.aiops.contracts.JobFailRequest;
import dev.lanshi.aiops.contracts.JobHeartbeatRequest;
import dev.lanshi.aiops.contracts.JobLogCreate;
import dev.lanshi.aiops.contracts.ValidationException;
import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import dev.lanshi.aiops.infrastructure.execution.registry.ActionSchemaValidator;
import dev.lanshi.aiops.infrastructure.execution.registry.DefaultActionRegistry;
import jakarta.servlet.http.HttpServletRequest;
import java.util.ArrayList;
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
 * Control-plane Job creation, dispatch leases and log endpoints.
 */
@RestController
public final class JobsController {

    private final JobService jobService;
    private final IncidentService incidentService;
    private final RequestAuthenticator authenticator;
    private final dev.lanshi.aiops.infrastructure.execution.registry.ActionRegistry registry =
        DefaultActionRegistry.build();

    public JobsController(
        JobService jobService,
        IncidentService incidentService,
        RequestAuthenticator authenticator
    ) {
        this.jobService = jobService;
        this.incidentService = incidentService;
        this.authenticator = authenticator;
    }

    @PostMapping("/api/v1/jobs")
    public ResponseEntity<Map<String, Object>> createJob(
        @RequestBody JobCreate payload,
        HttpServletRequest request
    ) {
        var principal = requireOperator(request);
        var action = registry
            .get(payload.action())
            .orElseThrow(() -> new ApiError(
                ErrorCode.UNKNOWN_ACTION_ID,
                "Action is not registered: " + payload.action()
            ));
        var violations = ActionSchemaValidator.validate(
            action.schema(),
            payload.params()
        );
        if (!violations.isEmpty()) {
            throw new ApiError(
                ErrorCode.VALIDATION_ERROR,
                "Job params do not match the registered Action schema"
            );
        }
        if (payload.machineId() != null) {
            RolePolicy.requireMachineAccess(principal, payload.machineId());
        }
        if (payload.incidentId() != null) {
            var incident = incidentService.getIncident(payload.incidentId());
            var scope = RolePolicy.machineScope(principal);
            if (
                scope != null
                    && !scope.contains(incident.get("machine_id"))
            ) {
                throw new ApiError(
                    ErrorCode.FORBIDDEN,
                    "Incident is outside the user's machine scope",
                    Map.of("incident_id", payload.incidentId())
                );
            }
        }
        var boundRequestedBy = ActorBinding.bind(
            principal,
            payload.requestedBy(),
            "requested_by",
            false,
            null
        );
        var requestedBy = boundRequestedBy == null
            || boundRequestedBy.isEmpty()
            ? principal.username()
            : boundRequestedBy;
        var job = jobService.createJobCommitted(
            payload.action(),
            payload.target(),
            payload.params(),
            payload.incidentId(),
            payload.machineId(),
            "manual",
            requestedBy,
            payload.riskLevel(),
            payload.idempotencyKey(),
            payload.leaseSeconds(),
            payload.maxAttempts()
        );
        return ResponseEntity.status(201).body(job);
    }

    @GetMapping("/api/v1/jobs")
    public Map<String, Object> listJobs(
        @RequestParam(required = false) String status,
        @RequestParam(name = "incident_id", required = false) String incidentId,
        @RequestParam(name = "machine_id", required = false) String machineId,
        @RequestParam(defaultValue = "50") int limit,
        @RequestParam(defaultValue = "0") int offset,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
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
        if (machineId != null && !machineId.isEmpty()) {
            RolePolicy.requireMachineAccess(principal, machineId);
        }
        var result = jobService.listJobs(
            status == null || status.isBlank() ? null : status,
            incidentId == null || incidentId.isBlank() ? null : incidentId,
            machineId == null || machineId.isBlank() ? null : machineId,
            limit,
            offset
        );
        var scope = RolePolicy.machineScope(principal);
        if (scope != null) {
            @SuppressWarnings("unchecked")
            var items = (List<Map<String, Object>>) result.get("items");
            var filtered = new ArrayList<Map<String, Object>>();
            for (var item : items) {
                var itemMachine = item.get("machine_id");
                if (itemMachine == null || scope.contains(itemMachine)) {
                    filtered.add(item);
                }
            }
            result.put("items", filtered);
        }
        return result;
    }

    @GetMapping("/api/v1/jobs/{jobId}")
    public Map<String, Object> getJob(
        @PathVariable String jobId,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        return requireJobAccess(principal, jobId);
    }

    @PostMapping("/api/v1/machines/{machineId}/jobs/claim")
    public Map<String, Object> claimMachineJob(
        @PathVariable String machineId,
        @RequestBody(required = false) JobClaimRequest payload,
        HttpServletRequest request
    ) {
        var principal = requireOperator(request);
        RolePolicy.requireMachineAccess(principal, machineId);
        return jobService.claimJob(machineId, payload);
    }

    @PostMapping("/api/v1/jobs/{jobId}/heartbeat")
    public Map<String, Object> heartbeat(
        @PathVariable String jobId,
        @RequestBody JobHeartbeatRequest payload,
        HttpServletRequest request
    ) {
        var principal = requireOperator(request);
        requireJobAccess(principal, jobId);
        return jobService.heartbeatJob(jobId, payload);
    }

    @PostMapping("/api/v1/jobs/{jobId}/complete")
    public Map<String, Object> complete(
        @PathVariable String jobId,
        @RequestBody JobCompleteRequest payload,
        HttpServletRequest request
    ) {
        var principal = requireOperator(request);
        requireJobAccess(principal, jobId);
        return jobService.completeJob(jobId, payload);
    }

    @PostMapping("/api/v1/jobs/{jobId}/fail")
    public Map<String, Object> fail(
        @PathVariable String jobId,
        @RequestBody JobFailRequest payload,
        HttpServletRequest request
    ) {
        var principal = requireOperator(request);
        requireJobAccess(principal, jobId);
        return jobService.failJob(jobId, payload);
    }

    @PostMapping("/api/v1/jobs/{jobId}/cancel")
    public Map<String, Object> cancel(
        @PathVariable String jobId,
        @RequestBody(required = false) JobCancelRequest payload,
        HttpServletRequest request
    ) {
        var principal = requireOperator(request);
        requireJobAccess(principal, jobId);
        return jobService.cancelJob(
            jobId,
            payload == null ? null : payload.reason()
        );
    }

    @GetMapping("/api/v1/jobs/{jobId}/logs")
    public Map<String, Object> listLogs(
        @PathVariable String jobId,
        @RequestParam(name = "after_id", defaultValue = "0") long afterId,
        @RequestParam(defaultValue = "200") int limit,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        requireJobAccess(principal, jobId);
        validateLogQuery(afterId, limit);
        return jobService.listLogs(jobId, afterId, limit);
    }

    @PostMapping("/api/v1/jobs/{jobId}/logs")
    public ResponseEntity<Map<String, Object>> appendLog(
        @PathVariable String jobId,
        @RequestBody JobLogCreate payload,
        HttpServletRequest request
    ) {
        var principal = requireOperator(request);
        requireJobAccess(principal, jobId);
        return ResponseEntity.status(201).body(
            jobService.appendJobLog(jobId, payload)
        );
    }

    @GetMapping("/api/v1/incidents/{incidentId}/job-logs")
    public Map<String, Object> listIncidentLogs(
        @PathVariable String incidentId,
        @RequestParam(name = "after_id", defaultValue = "0") long afterId,
        @RequestParam(defaultValue = "200") int limit,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        var incident = incidentService.getIncident(incidentId);
        var scope = RolePolicy.machineScope(principal);
        if (scope != null && !scope.contains(incident.get("machine_id"))) {
            throw new ApiError(
                ErrorCode.FORBIDDEN,
                "Incident is outside the user's machine scope",
                Map.of("incident_id", incidentId)
            );
        }
        validateLogQuery(afterId, limit);
        return jobService.listIncidentLogs(incidentId, afterId, limit);
    }

    private dev.lanshi.aiops.application.identity.Principal requireOperator(
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        RolePolicy.requireRole(principal, "operator");
        return principal;
    }

    private Map<String, Object> requireJobAccess(
        dev.lanshi.aiops.application.identity.Principal principal,
        String jobId
    ) {
        var job = jobService.getJob(jobId);
        var machineId = job.get("machine_id");
        if (machineId instanceof String machine
            && !machine.isEmpty()) {
            RolePolicy.requireMachineAccess(principal, machine);
        }
        return job;
    }

    private static void validateLogQuery(long afterId, int limit) {
        if (afterId < 0) {
            throw new ValidationException(
                "after_id",
                "Input should be greater than or equal to 0",
                "greater_than_equal"
            );
        }
        if (limit < 1 || limit > 500) {
            throw new ValidationException(
                "limit",
                "Input should be between 1 and 500",
                "greater_than_equal"
            );
        }
    }
}
