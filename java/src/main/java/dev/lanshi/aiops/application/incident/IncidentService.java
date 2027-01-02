package dev.lanshi.aiops.application.incident;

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
import dev.lanshi.aiops.application.jobs.JobService;
import dev.lanshi.aiops.domain.ai.DshPiPermissionMode;
import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import dev.lanshi.aiops.domain.incident.IncidentStatus;
import dev.lanshi.aiops.domain.time.Timestamps;
import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.integrations.ai.AiPolicyService;
import dev.lanshi.aiops.infrastructure.integrations.ai.AiPolicyService.PolicyResult;
import dev.lanshi.aiops.infrastructure.integrations.approvals.CallbackEnvelope;
import dev.lanshi.aiops.infrastructure.persistence.CallbackDeliveryRecord;
import dev.lanshi.aiops.infrastructure.persistence.Database;
import dev.lanshi.aiops.infrastructure.persistence.FeishuMessageReceiptRecord;
import dev.lanshi.aiops.infrastructure.persistence.IdempotencyRecord;
import dev.lanshi.aiops.infrastructure.persistence.IncidentApprovalRecord;
import dev.lanshi.aiops.infrastructure.persistence.IncidentEventRecord;
import dev.lanshi.aiops.infrastructure.persistence.IncidentRecord;
import dev.lanshi.aiops.infrastructure.persistence.IncidentRepository;
import dev.lanshi.aiops.infrastructure.persistence.MaintenanceWindowRecord;
import dev.lanshi.aiops.infrastructure.security.ApprovalParamsHash;
import dev.lanshi.aiops.infrastructure.security.Redactor;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;

/**
 * Incident intake, query, acknowledgement, resolution and state transition
 * use cases. Ported from the Python IncidentService core mixins.
 */
@Service
public final class IncidentService {

    public static final String UNBOUND_PARAMS_HASH = "sha256:unbound";
    private static final Duration DEFAULT_APPROVAL_TTL = Duration.ofMinutes(15);
    private static final int MAX_GUIDANCE_HISTORY_ROUNDS = 5;
    private static final Set<String> HEALTH_PASS_WORDS = Set.of(
        "passed",
        "success",
        "ok",
        "healthy",
        "active",
        "ready"
    );
    private static final Map<IncidentStatus, String> STAGE_BY_STATUS = Map.of(
        IncidentStatus.RECEIVED,
        "intake",
        IncidentStatus.REMEDIATING,
        "remediation",
        IncidentStatus.VERIFYING,
        "verification",
        IncidentStatus.AI_ANALYZING,
        "ai",
        IncidentStatus.AWAITING_HUMAN,
        "approval",
        IncidentStatus.CLOSED,
        "resolution",
        IncidentStatus.ESCALATED,
        "escalation",
        IncidentStatus.FAILED,
        "failure",
        IncidentStatus.SUPPRESSED,
        "suppression"
    );
    private static final SecureRandom RANDOM = new SecureRandom();

    private final Database database;
    private final IncidentRepository repository;
    private final Settings settings;
    private final JobService jobService;
    private final AiPolicyService aiPolicy;

    public IncidentService(
        Database database,
        IncidentRepository repository,
        Settings settings,
        JobService jobService,
        AiPolicyService aiPolicy
    ) {
        this.database = database;
        this.repository = repository;
        this.settings = settings;
        this.jobService = jobService;
        this.aiPolicy = aiPolicy;
    }

    public record Result(int statusCode, Map<String, Object> body) {}

    // ------------------------------------------------------------------ create

    public Result createIncident(
        IncidentCreate data,
        String requestId,
        List<String> allowedMachineIds
    ) {
        var alertStatus = alertStatus(data);
        if ("resolved".equals(alertStatus)) {
            var response = database.inTransaction(() ->
                resolveAlert(data, requestId)
            );
            return new Result(200, response);
        }
        var machineId = resolveMachineId(data, allowedMachineIds);
        try {
            return database.inTransaction(() ->
                createIncidentInTransaction(data, machineId, requestId)
            );
        } catch (DataIntegrityViolationException integrity) {
            return database.inTransaction(() -> {
                var existing = repository
                    .findActiveIncident(data.source(), data.fingerprint())
                    .orElseThrow(() -> integrity);
                return new Result(
                    200,
                    deduplicate(existing, data, requestId)
                );
            });
        }
    }

    private Result createIncidentInTransaction(
        IncidentCreate data,
        String machineId,
        String requestId
    ) {
        var existing = repository.findActiveIncident(
            data.source(),
            data.fingerprint()
        );
        if (existing.isPresent()) {
            return new Result(
                200,
                deduplicate(existing.get(), data, requestId)
            );
        }
        var now = Timestamps.utcNow();
        var window = matchingWindow(data, machineId, now);
        if (window != null) {
            var suppressed = repository.findSuppressedWithin(
                data.source(),
                data.fingerprint(),
                window.startsAt(),
                window.endsAt()
            );
            if (suppressed.isPresent()) {
                var response = deduplicate(suppressed.get(), data, requestId);
                response.put("suppressed", true);
                response.put("maintenance_window", windowToMap(window));
                return new Result(200, response);
            }
            var incident = newIncidentRecord(
                data,
                machineId,
                "SUPPRESSED",
                now
            );
            var inserted = reload(repository.insertIncident(incident));
            addEvent(
                inserted,
                "incident_suppressed",
                "suppression",
                mapOf(
                    "source",
                    data.source(),
                    "fingerprint",
                    data.fingerprint(),
                    "window_id",
                    window.windowId()
                ),
                mapOf("status", "SUPPRESSED", "window_id", window.windowId()),
                "system",
                requestId,
                now
            );
            var response = incidentToMap(inserted);
            response.put("duplicate", false);
            response.put("deduplicated", false);
            response.put("suppressed", true);
            response.put("maintenance_window", windowToMap(window));
            response.put("idempotent", false);
            return new Result(200, response);
        }
        var incident = newIncidentRecord(data, machineId, "RECEIVED", now);
        var inserted = reload(repository.insertIncident(incident));
        addEvent(
            inserted,
            "incident_created",
            "intake",
            mapOf(
                "source",
                data.source(),
                "fingerprint",
                data.fingerprint(),
                "machine_id",
                machineId
            ),
            mapOf("status", "RECEIVED"),
            "system",
            requestId,
            now
        );
        var response = incidentToMap(inserted);
        response.put("duplicate", false);
        response.put("deduplicated", false);
        response.put("idempotent", false);
        return new Result(201, response);
    }

    private IncidentRecord newIncidentRecord(
        IncidentCreate data,
        String machineId,
        String status,
        Instant now
    ) {
        return new IncidentRecord(
            0,
            nextIncidentId(now),
            data.source(),
            data.fingerprint(),
            data.service(),
            data.target(),
            data.severity(),
            status,
            data.alert(),
            null,
            null,
            null,
            data.occurredAt() == null ? now : data.occurredAt(),
            now,
            now,
            null,
            0,
            machineId,
            null
        );
    }

    private Map<String, Object> deduplicate(
        IncidentRecord incident,
        IncidentCreate data,
        String requestId
    ) {
        var now = Timestamps.utcNow();
        repository.incrementDedup(incident.id(), now);
        var refreshed = reload(incident.id());
        addEvent(
            refreshed,
            "duplicate_received",
            "dedup",
            mapOf(
                "source",
                data.source(),
                "fingerprint",
                data.fingerprint(),
                "occurred_at",
                Timestamps.isoformatZ(data.occurredAt())
            ),
            mapOf(
                "duplicate_count",
                refreshed.dedupCount(),
                "status",
                refreshed.status(),
                "dangerous_action_executed",
                false
            ),
            "system",
            requestId,
            now
        );
        var response = incidentToMap(refreshed);
        response.put("duplicate", true);
        response.put("deduplicated", true);
        response.put("idempotent", false);
        return response;
    }

    private Map<String, Object> resolveAlert(
        IncidentCreate data,
        String requestId
    ) {
        var now = Timestamps.utcNow();
        var found = repository.findLatestActive(data.source(), data.fingerprint());
        if (found.isEmpty()) {
            var ignored = new LinkedHashMap<String, Object>();
            ignored.put("resolved", true);
            ignored.put("closed", false);
            ignored.put("source", data.source());
            ignored.put("fingerprint", data.fingerprint());
            ignored.put("incident", null);
            ignored.put("duplicate", false);
            ignored.put("deduplicated", false);
            ignored.put("idempotent", false);
            return ignored;
        }
        var incident = found.get();
        var resolution = mapOf(
            "summary",
            "alert resolved by monitoring source",
            "auto_recovered",
            true,
            "source",
            data.source(),
            "resolved_at",
            Timestamps.isoformatZ(now),
            "request_id",
            requestId
        );
        var withResolution = incident.withResolution(resolution, now);
        repository.updateIncident(withResolution);
        var transition = applyTransition(
            withResolution,
            IncidentStatus.CLOSED,
            "system",
            requestId,
            mapOf("reason", "monitoring source resolved alert", "source", data.source()),
            mapOf("resolution", resolution),
            "incident_auto_resolved"
        );
        repository.cancelActiveJobsForIncident(
            incident.incidentId(),
            "alert resolved",
            now
        );
        var response = incidentToMap(transition.incident());
        response.put("resolved", true);
        response.put("closed", true);
        response.put("event", eventToMap(transition.event()));
        response.put("duplicate", false);
        response.put("deduplicated", false);
        response.put("idempotent", false);
        return response;
    }

    private IncidentRecord reload(long id) {
        return repository
            .findIncidentByNumericId(id)
            .orElseThrow(() -> new IllegalStateException(
                "Incident row not found after insert: " + id
            ));
    }

    // ------------------------------------------------------------------ queries

    public Map<String, Object> listIncidents(
        String service,
        String severity,
        String status,
        String fingerprint,
        String source,
        String machineId,
        List<String> machineIds,
        Instant fromTime,
        Instant toTime,
        int limit,
        int offset
    ) {
        int cappedLimit = Math.max(1, Math.min(limit, 200));
        int cappedOffset = Math.max(0, offset);
        var rows = repository.listIncidents(
            service,
            severity,
            status,
            fingerprint,
            source,
            machineId,
            machineIds,
            fromTime,
            toTime,
            cappedLimit,
            cappedOffset
        );
        long total = repository.countIncidents(
            service,
            severity,
            status,
            fingerprint,
            source,
            machineId,
            machineIds,
            fromTime,
            toTime
        );
        var items = rows.stream().map(IncidentService::incidentToMap).toList();
        var result = new LinkedHashMap<String, Object>();
        result.put("items", items);
        result.put("incidents", items);
        result.put("total", total);
        result.put("limit", cappedLimit);
        result.put("offset", cappedOffset);
        return result;
    }

    public Map<String, Object> getIncident(String incidentId) {
        return incidentToMap(findIncident(incidentId));
    }

    public Map<String, Object> getTimeline(String incidentId) {
        findIncident(incidentId);
        var items = repository
            .listEvents(incidentId)
            .stream()
            .map(IncidentService::eventToMap)
            .toList();
        var result = new LinkedHashMap<String, Object>();
        result.put("incident_id", incidentId);
        result.put("events", items);
        result.put("items", items);
        result.put("total", items.size());
        return result;
    }

    public Map<String, Object> getApprovals(String incidentId) {
        findIncident(incidentId);
        var items = repository
            .listApprovals(incidentId)
            .stream()
            .map(IncidentService::approvalToMap)
            .toList();
        var result = new LinkedHashMap<String, Object>();
        result.put("incident_id", incidentId);
        result.put("approvals", items);
        result.put("items", items);
        result.put("total", items.size());
        return result;
    }

    // ------------------------------------------------------------------ ack

    public Map<String, Object> ackIncident(String incidentId, AckRequest request) {
        var payload = mapOf(
            "request_id",
            request.requestId(),
            "operator",
            request.operator(),
            "note",
            request.note()
        );
        return database.inTransaction(() -> {
            var replay = readIdempotency(
                "ack:" + incidentId,
                request.requestId(),
                payload
            );
            if (replay != null) {
                return replay;
            }
            var incident = findIncident(incidentId);
            requireNotClosed(incident);
            var now = Timestamps.utcNow();
            var updated = incident.withStatus(incident.status(), now, incident.closedAt());
            repository.updateIncident(updated);
            var event = addEvent(
                updated,
                "alert_acknowledged",
                "ack",
                mapOf("note", request.note()),
                mapOf("status", updated.status()),
                request.operator(),
                request.requestId(),
                now
            );
            var response = incidentToMap(updated);
            response.put("acknowledged", true);
            response.put("event", eventToMap(event));
            response.put("idempotent", false);
            writeIdempotency(
                "ack:" + incidentId,
                request.requestId(),
                payload,
                response,
                200
            );
            return response;
        });
    }

    // ------------------------------------------------------------------ resolve

    public Map<String, Object> resolveIncident(
        String incidentId,
        ResolveRequest request
    ) {
        var payload = mapOf(
            "request_id",
            request.requestId(),
            "operator",
            request.operator(),
            "resolution",
            request.resolution(),
            "health_check",
            request.healthCheck(),
            "manual_close",
            request.manualClose(),
            "note",
            request.note()
        );
        var scope = "resolve:" + incidentId;
        var replay = readIdempotency(scope, request.requestId(), payload);
        if (replay != null) {
            return replay;
        }
        var incident = findIncident(incidentId);
        requireNotClosed(incident);
        var health = healthCheckPassed(request.healthCheck());
        if (!request.manualClose() && request.healthCheck() == null) {
            throw new ApiError(
                ErrorCode.RESOLUTION_EVIDENCE_REQUIRED,
                "Resolving an incident requires a passed health check or explicit manual_close"
            );
        }
        var now = Timestamps.utcNow();
        if (request.healthCheck() != null && !health.passed()) {
            if (!request.manualClose()) {
                var failed = database.inTransaction(() ->
                    addEvent(
                        incident,
                        "health_check_failed",
                        "verification",
                        mapOf("health_check", health.payload()),
                        mapOf(
                            "passed",
                            false,
                            "status",
                            incident.status(),
                            "manual_close_override",
                            false
                        ),
                        request.operator(),
                        request.requestId(),
                        now
                    )
                );
                throw new ApiError(
                    ErrorCode.HEALTH_CHECK_FAILED,
                    "Health check did not pass; incident was not closed",
                    Map.of("event_id", failed.id())
                );
            }
            return database.inTransaction(() ->
                resolveInTransaction(incident, request, health, payload, now)
            );
        }
        return database.inTransaction(() ->
            resolveInTransaction(incident, request, health, payload, now)
        );
    }

    private Map<String, Object> resolveInTransaction(
        IncidentRecord incident,
        ResolveRequest request,
        HealthCheck health,
        Map<String, Object> payload,
        Instant now
    ) {
        if (request.healthCheck() != null && !health.passed()) {
            addEvent(
                incident,
                "health_check_failed",
                "verification",
                mapOf("health_check", health.payload()),
                mapOf(
                    "passed",
                    false,
                    "status",
                    incident.status(),
                    "manual_close_override",
                    true
                ),
                request.operator(),
                request.requestId(),
                now
            );
        }
        var resolutionData = new LinkedHashMap<String, Object>();
        resolutionData.put("summary", request.resolution());
        resolutionData.put("manual_close", request.manualClose());
        resolutionData.put("operator", request.operator());
        resolutionData.put("note", request.note());
        resolutionData.put("health_check", health.payload());
        resolutionData.put("request_id", request.requestId());
        resolutionData.put("resolved_at", Timestamps.isoformatZ(now));
        String eventType;
        IncidentStatus.fromWire(incident.status());
        IncidentStatus.validateTransition(
            IncidentStatus.fromWire(incident.status()),
            IncidentStatus.CLOSED
        );
        if (request.manualClose()) {
            eventType = "incident_closed_manually";
        } else {
            addEvent(
                incident,
                "health_check_passed",
                "verification",
                mapOf("health_check", health.payload()),
                mapOf("passed", true),
                request.operator(),
                request.requestId(),
                now
            );
            eventType = "incident_resolved";
        }
        var withResolution = incident.withResolution(resolutionData, now);
        repository.updateIncident(withResolution);
        var transition = applyTransition(
            withResolution,
            IncidentStatus.CLOSED,
            request.operator(),
            request.requestId(),
            mapOf(
                "manual_close",
                request.manualClose(),
                "resolution_recorded",
                true
            ),
            mapOf("resolution", resolutionData),
            eventType
        );
        var response = incidentToMap(transition.incident());
        response.put("event", eventToMap(transition.event()));
        response.put("idempotent", false);
        writeIdempotency(
            "resolve:" + incident.incidentId(),
            request.requestId(),
            payload,
            response,
            200
        );
        return response;
    }

    // ------------------------------------------------------------------ approvals

    public Map<String, Object> createApprovalRequest(
        String incidentId,
        ApprovalCreateRequest request
    ) {
        return database.inTransaction(() -> {
            var incident = findIncident(incidentId);
            requireNotClosed(incident);
            var binding = normalizeBinding(
                request.approvedAction(),
                request.approvedParamsHash(),
                request.approvedParams()
            );
            if (binding.finalHash().isEmpty()) {
                throw new ApiError(
                    ErrorCode.VALIDATION_ERROR,
                    "approved_params_hash or approved_params is required"
                );
            }
            if (request.approvalId() != null) {
                var existing = repository.findApprovalById(request.approvalId());
                if (existing.isPresent()) {
                    var approval = existing.get();
                    if (approval.incidentId().equals(incidentId)
                        && approval.approvedAction().equals(binding.action())
                        && approval.approvedParamsHash().equals(binding.finalHash())
                        && approval.decision().equals("pending")) {
                        var approvalMap = approvalToMap(approval);
                        var data = new LinkedHashMap<>(approvalMap);
                        data.put("approval", approvalMap);
                        data.put("idempotent", true);
                        return data;
                    }
                    throw new ApiError(
                        ErrorCode.CONFLICT,
                        "Approval id already exists with a different binding"
                    );
                }
            }
            var approval = createPendingApproval(
                incident,
                request.approvalId(),
                binding.action(),
                binding.finalHash(),
                binding.suppliedParams(),
                request.expiresAt(),
                request.actionKind()
            );
            var event = addEvent(
                incident,
                "approval_requested",
                "approval",
                mapOf(
                    "approval_id",
                    approval.approvalId(),
                    "approved_action",
                    approval.approvedAction(),
                    "approved_params_hash",
                    approval.approvedParamsHash(),
                    "action_kind",
                    approval.actionKind()
                ),
                mapOf(
                    "expires_at",
                    Timestamps.isoformatZ(approval.expiresAt())
                ),
                "system",
                null,
                Timestamps.utcNow()
            );
            var approvalMap = approvalToMap(approval);
            var data = new LinkedHashMap<>(approvalMap);
            data.put("incident_id", incident.incidentId());
            data.put("approval", approvalMap);
            data.put("event", eventToMap(event));
            data.put("idempotent", false);
            return data;
        });
    }

    public Map<String, Object> bindNotificationAction(
        String incidentId,
        BindNotificationActionRequest request
    ) {
        return database.inTransaction(() -> {
            var incident = findIncident(incidentId);
            var approval = repository
                .findApprovalById(request.approvalId())
                .filter(item -> item.incidentId().equals(incident.incidentId()))
                .orElseThrow(() -> new ApiError(
                    ErrorCode.NOT_FOUND,
                    "Approval not found for incident"
                ));
            if (request.notificationActionId().equals(approval.notificationActionId())) {
                var data = approvalToMap(approval);
                data.put("bound", true);
                data.put("idempotent", true);
                return data;
            }
            if (approval.notificationActionId() != null
                && !approval.notificationActionId().isEmpty()) {
                throw new ApiError(
                    ErrorCode.CONFLICT,
                    "Approval is already bound to another notification action"
                );
            }
            var conflict = repository.findApprovalByNotificationActionId(
                request.notificationActionId()
            );
            if (conflict.isPresent()
                && !conflict.get().approvalId().equals(approval.approvalId())) {
                throw new ApiError(
                    ErrorCode.CONFLICT,
                    "notification_action_id is already bound to another approval"
                );
            }
            var updated = approval.withNotificationAction(
                request.notificationActionId()
            );
            repository.updateApproval(updated);
            var event = addEvent(
                incident,
                "notification_action_bound",
                "approval",
                mapOf(
                    "approval_id",
                    approval.approvalId(),
                    "notification_action_id",
                    request.notificationActionId()
                ),
                mapOf("bound", true),
                "system",
                null,
                Timestamps.utcNow()
            );
            var data = approvalToMap(updated);
            data.put("bound", true);
            data.put("event", eventToMap(event));
            data.put("idempotent", false);
            return data;
        });
    }

    public Map<String, Object> bindFeishuThread(
        String incidentId,
        FeishuThreadBindRequest request
    ) {
        var approvalChat = settings.feishuApprovalChatId() == null
            ? ""
            : settings.feishuApprovalChatId().strip();
        if (approvalChat.isEmpty()) {
            throw new ApiError(
                ErrorCode.FORBIDDEN,
                "Feishu approval chat is not configured"
            );
        }
        if (!request.chatId().equals(approvalChat)) {
            throw new ApiError(
                ErrorCode.FORBIDDEN,
                "Feishu chat is not the configured approval chat"
            );
        }
        var allowedChats = settings.feishuAllowedChatIds().stream()
            .filter(item -> item != null)
            .map(String::strip)
            .filter(item -> !item.isEmpty())
            .toList();
        if (!allowedChats.contains(request.chatId())) {
            throw new ApiError(
                ErrorCode.FORBIDDEN,
                "Feishu chat is not allowlisted"
            );
        }
        var existing = repository.findFeishuMessageReceipt(
            request.messageId()
        );
        if (existing.isPresent()) {
            return feishuThreadBindingResponse(
                existing.get(),
                incidentId,
                request.chatId(),
                true
            );
        }
        var receipt = new FeishuMessageReceiptRecord(
            request.messageId(),
            null,
            request.chatId(),
            null,
            incidentId,
            Timestamps.utcNow()
        );
        try {
            repository.insertFeishuMessageReceipt(receipt);
        } catch (DataIntegrityViolationException exception) {
            var conflicted = repository.findFeishuMessageReceipt(
                request.messageId()
            ).orElseThrow(() -> new ApiError(
                ErrorCode.CONFLICT,
                "Feishu message binding conflicted; retry the request"
            ));
            return feishuThreadBindingResponse(
                conflicted,
                incidentId,
                request.chatId(),
                true
            );
        }
        var response = new LinkedHashMap<String, Object>();
        response.put("ok", true);
        response.put("incident_id", incidentId);
        response.put("chat_id", request.chatId());
        response.put("message_id", request.messageId());
        response.put("duplicate", false);
        response.put("idempotent", false);
        return response;
    }

    private static Map<String, Object> feishuThreadBindingResponse(
        FeishuMessageReceiptRecord receipt,
        String incidentId,
        String chatId,
        boolean duplicate
    ) {
        if (
            !incidentId.equals(receipt.incidentId())
                || !chatId.equals(receipt.chatId() == null ? "" : receipt.chatId())
        ) {
            throw new ApiError(
                ErrorCode.CONFLICT,
                "Feishu message is already bound to another incident or chat"
            );
        }
        var response = new LinkedHashMap<String, Object>();
        response.put("ok", true);
        response.put("incident_id", receipt.incidentId());
        response.put("chat_id", receipt.chatId());
        response.put("message_id", receipt.messageId());
        response.put("duplicate", duplicate);
        response.put("idempotent", duplicate);
        return response;
    }

    // ------------------------------------------------------------------ execution

    public Map<String, Object> recordExecution(
        String incidentId,
        ExecutionReport request
    ) {
        var payload = mapOf(
            "request_id",
            request.requestId(),
            "action",
            request.action(),
            "target",
            request.target(),
            "success",
            request.success(),
            "exit_code",
            request.exitCode(),
            "result",
            request.result(),
            "error",
            request.error(),
            "duration_ms",
            request.durationMs(),
            "operator",
            request.operator()
        );
        var scope = "execution:" + incidentId;
        return database.inTransaction(() -> {
            var replay = readIdempotency(scope, request.requestId(), payload);
            if (replay != null) {
                return replay;
            }
            var incident = findIncident(incidentId);
            if (!incident.status().equals("REMEDIATING")) {
                throw new ApiError(
                    ErrorCode.INVALID_STATE_TRANSITION,
                    "Incident must be REMEDIATING to record execution, current status is "
                        + incident.status()
                );
            }
            var now = Timestamps.utcNow();
            var event = addEvent(
                incident,
                "action_executed",
                "remediation",
                mapOf(
                    "action",
                    request.action(),
                    "target",
                    request.target(),
                    "machine_id",
                    incident.machineId(),
                    "exit_code",
                    request.exitCode(),
                    "duration_ms",
                    request.durationMs()
                ),
                mapOf(
                    "success",
                    request.success(),
                    "result",
                    request.result(),
                    "error",
                    request.error()
                ),
                request.operator(),
                request.requestId(),
                now
            );
            var target = request.success()
                ? IncidentStatus.VERIFYING
                : IncidentStatus.AI_ANALYZING;
            var transition = applyTransition(
                incident,
                target,
                request.operator(),
                request.requestId(),
                mapOf("action", request.action(), "success", request.success()),
                null,
                "status_transition"
            );
            var response = incidentToMap(transition.incident());
            response.put("event", eventToMap(event));
            response.put("transition_event", eventToMap(transition.event()));
            response.put("idempotent", false);
            writeIdempotency(
                scope,
                request.requestId(),
                payload,
                response,
                200
            );
            return response;
        });
    }

    public Map<String, Object> recordHealthCheck(
        String incidentId,
        HealthCheckReport request
    ) {
        var payload = mapOf(
            "request_id",
            request.requestId(),
            "action",
            request.action(),
            "success",
            request.success(),
            "result",
            request.result(),
            "error",
            request.error(),
            "operator",
            request.operator()
        );
        var scope = "health_check:" + incidentId;
        return database.inTransaction(() -> {
            var replay = readIdempotency(scope, request.requestId(), payload);
            if (replay != null) {
                return replay;
            }
            var incident = findIncident(incidentId);
            requireNotClosed(incident);
            var now = Timestamps.utcNow();
            var event = addEvent(
                incident,
                "health_check_reported",
                "verification",
                mapOf(
                    "action",
                    request.action(),
                    "machine_id",
                    incident.machineId()
                ),
                mapOf(
                    "success",
                    request.success(),
                    "result",
                    request.result(),
                    "error",
                    request.error()
                ),
                request.operator(),
                request.requestId(),
                now
            );
            TransitionResult transition;
            if (Boolean.TRUE.equals(request.success())) {
                IncidentStatus.validateTransition(
                    IncidentStatus.fromWire(incident.status()),
                    IncidentStatus.CLOSED
                );
                var resolution = mapOf(
                    "summary",
                    "health check passed",
                    "manual_close",
                    false,
                    "operator",
                    request.operator(),
                    "health_check",
                    mapOf(
                        "action",
                        request.action(),
                        "success",
                        true,
                        "result",
                        request.result()
                    ),
                    "request_id",
                    request.requestId(),
                    "resolved_at",
                    Timestamps.isoformatZ(now)
                );
                var withResolution = incident.withResolution(resolution, now);
                repository.updateIncident(withResolution);
                transition = applyTransition(
                    withResolution,
                    IncidentStatus.CLOSED,
                    request.operator(),
                    request.requestId(),
                    mapOf("action", request.action(), "health_check", true),
                    mapOf("resolution", resolution),
                    "incident_resolved"
                );
            } else {
                transition = applyTransition(
                    incident,
                    IncidentStatus.AI_ANALYZING,
                    request.operator(),
                    request.requestId(),
                    mapOf("action", request.action(), "health_check", false),
                    null,
                    "status_transition"
                );
            }
            var response = incidentToMap(transition.incident());
            response.put("event", eventToMap(event));
            response.put("transition_event", eventToMap(transition.event()));
            response.put("idempotent", false);
            writeIdempotency(
                scope,
                request.requestId(),
                payload,
                response,
                200
            );
            return response;
        });
    }

    // ------------------------------------------------------------------ approval decisions

    public Map<String, Object> approveIncident(
        String incidentId,
        ApproveRequest request
    ) {
        var actor = request.actor();
        var payload = mapOf(
            "approval_id",
            request.approvalId(),
            "approved_action",
            request.approvedAction(),
            "approved_params_hash",
            request.approvedParamsHash(),
            "approved_params",
            request.approvedParams(),
            "operator",
            request.operator(),
            "approved_by",
            request.approvedBy(),
            "expires_at",
            request.expiresAt() == null
                ? null
                : Timestamps.isoformatZ(request.expiresAt()),
            "reason",
            request.reason()
        );
        var scope = "approve:" + incidentId;
        return database.inTransaction(() -> {
            var replay = readIdempotency(scope, request.approvalId(), payload);
            if (replay != null) {
                return replay;
            }
            var now = Timestamps.utcNow();
            if (request.expiresAt() != null
                && !request.expiresAt().isAfter(now)) {
                throw new ApiError(
                    ErrorCode.APPROVAL_EXPIRED,
                    "Approval expiration must be in the future"
                );
            }
            var incident = findIncident(incidentId);
            var binding = normalizeBinding(
                request.approvedAction(),
                request.approvedParamsHash(),
                request.approvedParams()
            );
            if (binding.finalHash().isEmpty()) {
                throw new ApiError(
                    ErrorCode.APPROVAL_BINDING_MISMATCH,
                    "approved_params_hash or approved_params is required to approve"
                );
            }
            if (!incident.status().equals("AWAITING_HUMAN")) {
                throw new ApiError(
                    ErrorCode.INVALID_STATE_TRANSITION,
                    "Incident must be AWAITING_HUMAN to approve, current status is "
                        + incident.status(),
                    mapOf("current", incident.status(), "target", "REMEDIATING")
                );
            }
            var existing = repository.findApprovalById(request.approvalId());
            IncidentApprovalRecord approval;
            if (existing.isPresent()) {
                approval = validatePendingApproval(
                    existing.get(),
                    incident,
                    binding.action(),
                    binding.finalHash(),
                    binding.suppliedParams()
                );
            } else {
                var diagnosis = incident.aiDiagnosis() == null
                    ? Map.<String, Object>of()
                    : incident.aiDiagnosis();
                if (diagnosis.get("proposed_action") instanceof String proposed
                    && !proposed.isEmpty()
                    && !proposed.equals(binding.action())) {
                    throw new ApiError(
                        ErrorCode.APPROVAL_BINDING_MISMATCH,
                        "Approved action does not match the AI proposal",
                        mapOf("expected_action", proposed)
                    );
                }
                approval = createPendingApproval(
                    incident,
                    request.approvalId(),
                    binding.action() == null ? "" : binding.action(),
                    binding.finalHash(),
                    binding.suppliedParams(),
                    request.expiresAt(),
                    "approval"
                );
            }
            var params = request.approvedParams() != null
                ? request.approvedParams()
                : approval.approvedParams();
            var newHash = approval.approvedParamsHash() == null
                || approval.approvedParamsHash().isEmpty()
                || approval.approvedParamsHash().equals(UNBOUND_PARAMS_HASH)
                ? binding.finalHash()
                : approval.approvedParamsHash();
            approval = approval.withDecision(
                "approved",
                actor,
                now,
                request.reason(),
                newHash,
                params
            );
            repository.updateApproval(approval);
            emitApprovalDecision(
                approval,
                "approved",
                actor,
                request.approvalId(),
                request.reason(),
                now
            );
            var transition = applyTransition(
                incident,
                IncidentStatus.REMEDIATING,
                actor,
                request.approvalId(),
                mapOf(
                    "approval_id",
                    approval.approvalId(),
                    "approved_action",
                    approval.approvedAction(),
                    "approved_params_hash",
                    approval.approvedParamsHash()
                ),
                mapOf("approval_decision", "approved"),
                "approval_approved"
            );
            var workflowPayload = mapOf(
                "incident_id",
                incident.incidentId(),
                "approval_id",
                approval.approvalId(),
                "approved_action",
                approval.approvedAction(),
                "approved_params",
                approval.approvedParams() == null
                    ? Map.of()
                    : approval.approvedParams(),
                "approved_params_hash",
                approval.approvedParamsHash(),
                "operator",
                actor,
                "target",
                incident.target(),
                "machine_id",
                incident.machineId(),
                "requested_at",
                Timestamps.isoformatZ(now)
            );
            var trigger = triggerRecoveryWorkflow(workflowPayload);
            var target = incident.machineId() != null && !incident.machineId().isEmpty()
                ? incident.machineId()
                : incident.target();
            var job = jobService.createJob(
                approval.approvedAction(),
                target,
                approval.approvedParams() == null
                    ? Map.of()
                    : approval.approvedParams(),
                incident.incidentId(),
                null,
                "approval",
                actor == null || actor.isEmpty() ? "operator" : actor,
                "medium",
                "approval:" + approval.approvalId()
            );
            var workflowEvent = addEvent(
                incident,
                "recovery_workflow_requested",
                "approval",
                mapOf(
                    "approval_id",
                    approval.approvalId(),
                    "approved_action",
                    approval.approvedAction(),
                    "approved_params_hash",
                    approval.approvedParamsHash()
                ),
                trigger,
                "system",
                request.approvalId(),
                now
            );
            var response = incidentToMap(transition.incident());
            response.put("approval", approvalToMap(approval));
            response.put("event", eventToMap(transition.event()));
            response.put("recovery_workflow", trigger);
            response.put("job", job);
            response.put("workflow_event", eventToMap(workflowEvent));
            response.put("idempotent", false);
            writeIdempotency(
                scope,
                request.approvalId(),
                payload,
                response,
                200
            );
            return response;
        });
    }

    public Map<String, Object> rejectIncident(
        String incidentId,
        RejectRequest request
    ) {
        var actor = request.actor();
        var payload = mapOf(
            "approval_id",
            request.approvalId(),
            "operator",
            request.operator(),
            "approved_by",
            request.approvedBy(),
            "reason",
            request.reason(),
            "approved_action",
            request.approvedAction(),
            "approved_params_hash",
            request.approvedParamsHash()
        );
        var scope = "reject:" + incidentId;
        return database.inTransaction(() -> {
            var replay = readIdempotency(scope, request.approvalId(), payload);
            if (replay != null) {
                return replay;
            }
            var incident = findIncident(incidentId);
            if (!incident.status().equals("AWAITING_HUMAN")) {
                throw new ApiError(
                    ErrorCode.INVALID_STATE_TRANSITION,
                    "Incident must be AWAITING_HUMAN to reject, current status is "
                        + incident.status()
                );
            }
            var binding = normalizeBinding(
                request.approvedAction(),
                request.approvedParamsHash(),
                null
            );
            var existing = repository.findApprovalById(request.approvalId());
            IncidentApprovalRecord approval;
            if (existing.isPresent()) {
                approval = validatePendingApproval(
                    existing.get(),
                    incident,
                    binding.action(),
                    binding.finalHash(),
                    null
                );
            } else {
                var diagnosis = incident.aiDiagnosis() == null
                    ? Map.<String, Object>of()
                    : incident.aiDiagnosis();
                var proposed = binding.action() != null
                    && !binding.action().isEmpty()
                    ? binding.action()
                    : diagnosis.get("proposed_action") instanceof String item
                        && !item.isEmpty()
                        ? item
                        : "unspecified";
                if (binding.action() != null
                    && !binding.action().isEmpty()
                    && diagnosis.get("proposed_action") instanceof String item
                    && !item.isEmpty()
                    && !proposed.equals(item)) {
                    throw new ApiError(
                        ErrorCode.APPROVAL_BINDING_MISMATCH,
                        "Action does not match the AI proposal"
                    );
                }
                approval = createPendingApproval(
                    incident,
                    request.approvalId(),
                    proposed,
                    binding.finalHash().isEmpty()
                        ? UNBOUND_PARAMS_HASH
                        : binding.finalHash(),
                    null,
                    Timestamps.utcNow().plus(DEFAULT_APPROVAL_TTL),
                    "approval"
                );
            }
            var now = Timestamps.utcNow();
            approval = approval.withDecision(
                "rejected",
                actor,
                now,
                request.reason(),
                approval.approvedParamsHash(),
                approval.approvedParams()
            );
            repository.updateApproval(approval);
            emitApprovalDecision(
                approval,
                "rejected",
                actor,
                request.approvalId(),
                request.reason(),
                now
            );
            var transition = applyTransition(
                incident,
                IncidentStatus.ESCALATED,
                actor,
                request.approvalId(),
                mapOf(
                    "approval_id",
                    approval.approvalId(),
                    "approved_action",
                    approval.approvedAction(),
                    "reason",
                    request.reason()
                ),
                mapOf("approval_decision", "rejected"),
                "approval_rejected"
            );
            var response = incidentToMap(transition.incident());
            response.put("approval", approvalToMap(approval));
            response.put("event", eventToMap(transition.event()));
            response.put("idempotent", false);
            writeIdempotency(
                scope,
                request.approvalId(),
                payload,
                response,
                200
            );
            return response;
        });
    }

    // ------------------------------------------------------------------ signed approval callbacks

    public Map<String, Object> processCallback(CallbackEnvelope envelope) {
        var outcome = database.inTransaction(() ->
            processCallbackInTransaction(envelope)
        );
        if (outcome.expired()) {
            throw new ApiError(
                ErrorCode.APPROVAL_EXPIRED,
                "Approval action has expired"
            );
        }
        return outcome.response();
    }

    private record CallbackOutcome(
        Map<String, Object> response,
        boolean expired
    ) {}

    private CallbackOutcome processCallbackInTransaction(
        CallbackEnvelope envelope
    ) {
        var approval = repository
            .findApprovalByNotificationActionId(envelope.actionId())
            .orElseThrow(() -> new ApiError(
                ErrorCode.UNKNOWN_ACTION_ID,
                "Callback action_id does not match any approval action"
            ));
        var incident = findIncident(approval.incidentId());
        if (
            envelope.incidentId() != null
                && !envelope.incidentId().isEmpty()
                && !envelope.incidentId().equals(incident.incidentId())
        ) {
            throw new ApiError(
                ErrorCode.APPROVAL_BINDING_MISMATCH,
                "Callback incident_id does not match the approval context"
            );
        }
        var existingDeliveries = repository
            .listCallbackDeliveriesByActionId(envelope.actionId());
        for (var delivery : existingDeliveries) {
            if (delivery.decision().equals(envelope.decision())) {
                var replay = new LinkedHashMap<>(
                    delivery.resultJson() == null
                        ? Map.<String, Object>of()
                        : delivery.resultJson()
                );
                replay.put("idempotent", true);
                return new CallbackOutcome(replay, false);
            }
            throw new ApiError(
                ErrorCode.ACTION_ALREADY_DECIDED,
                "A different decision was already processed for this action"
            );
        }
        var now = Timestamps.utcNow();
        if (!"pending".equals(approval.decision())) {
            var expected = switch (approval.decision()) {
                case "approved" -> "approve";
                case "rejected" -> "reject";
                case "takeover" -> "takeover";
                case "closed" -> "close";
                default -> null;
            };
            if (expected != null && expected.equals(envelope.decision())) {
                var replay = callbackResult(
                    incident,
                    approval,
                    envelope.decision(),
                    envelope.operator(),
                    null,
                    null,
                    null
                );
                replay.put("idempotent", true);
                return new CallbackOutcome(replay, false);
            }
            throw new ApiError(
                ErrorCode.ACTION_ALREADY_DECIDED,
                "Approval has already been decided as "
                    + approval.decision()
            );
        }
        if (!approval.expiresAt().isAfter(now)) {
            addEvent(
                incident,
                "approval_expired",
                "approval",
                mapOf(
                    "approval_id",
                    approval.approvalId(),
                    "action_id",
                    envelope.actionId()
                ),
                mapOf(
                    "expired_at",
                    Timestamps.isoformatZ(approval.expiresAt())
                ),
                envelope.operator(),
                null,
                now
            );
            return new CallbackOutcome(Map.of(), true);
        }
        if (
            envelope.approvedAction() != null
                && !envelope.approvedAction().isEmpty()
                && !envelope.approvedAction().equals(
                    approval.approvedAction()
                )
        ) {
            throw new ApiError(
                ErrorCode.APPROVAL_BINDING_MISMATCH,
                "Callback approved_action does not match the bound approval"
            );
        }
        var boundHash = approval.approvedParamsHash();
        if (
            envelope.approvedParamsHash() != null
                && !envelope.approvedParamsHash().isEmpty()
        ) {
            String suppliedHash;
            try {
                suppliedHash = ApprovalParamsHash.normalize(
                    envelope.approvedParamsHash()
                );
            } catch (IllegalArgumentException exception) {
                throw new ApiError(
                    ErrorCode.VALIDATION_ERROR,
                    exception.getMessage()
                );
            }
            if (
                !UNBOUND_PARAMS_HASH.equals(boundHash)
                    && !boundHash.equals(suppliedHash)
            ) {
                throw new ApiError(
                    ErrorCode.APPROVAL_BINDING_MISMATCH,
                    "Callback approved_params_hash does not match the bound approval"
                );
            }
            if (UNBOUND_PARAMS_HASH.equals(boundHash)) {
                if (
                    approval.approvedParams() != null
                        && !ApprovalParamsHash.paramsHash(
                            approval.approvedParams()
                        ).equals(suppliedHash)
                ) {
                    throw new ApiError(
                        ErrorCode.APPROVAL_BINDING_MISMATCH,
                        "Callback approved_params_hash does not match the stored approval parameters"
                    );
                }
                approval = approval.withBinding(
                    suppliedHash,
                    approval.approvedParams()
                );
            }
        } else if (
            UNBOUND_PARAMS_HASH.equals(boundHash)
                && "approve".equals(envelope.decision())
        ) {
            if (approval.approvedParams() == null) {
                if (!aiPolicy.isTrulyParameterless(approval.approvedAction())) {
                    throw new ApiError(
                        ErrorCode.APPROVAL_BINDING_MISMATCH,
                        "Approval must bind approved parameters before approval"
                    );
                }
                approval = approval.withBinding(
                    ApprovalParamsHash.paramsHash(Map.of()),
                    Map.of()
                );
            } else {
                approval = approval.withBinding(
                    ApprovalParamsHash.paramsHash(
                        approval.approvedParams()
                    ),
                    approval.approvedParams()
                );
            }
        }
        Map<String, Object> workflow = null;
        Map<String, Object> approvalJob = null;
        IncidentRecord resultingIncident = incident;
        IncidentEventRecord event;
        if ("approve".equals(envelope.decision())) {
            if (!incident.status().equals("AWAITING_HUMAN")) {
                throw new ApiError(
                    ErrorCode.INVALID_STATE_TRANSITION,
                    "Incident must be AWAITING_HUMAN to approve, current status is "
                        + incident.status()
                );
            }
            approval = approval.withDecision(
                "approved",
                envelope.operator(),
                now,
                approval.reason(),
                approval.approvedParamsHash(),
                approval.approvedParams()
            );
            repository.updateApproval(approval);
            emitApprovalDecision(
                approval,
                "approved",
                envelope.operator(),
                envelope.actionId(),
                null,
                now
            );
            var transition = applyTransition(
                incident,
                IncidentStatus.REMEDIATING,
                envelope.operator(),
                envelope.actionId(),
                mapOf(
                    "approval_id",
                    approval.approvalId(),
                    "approved_action",
                    approval.approvedAction(),
                    "approved_params_hash",
                    approval.approvedParamsHash(),
                    "source",
                    envelope.source()
                ),
                mapOf("approval_decision", "approved"),
                "approval_approved"
            );
            resultingIncident = transition.incident();
            event = transition.event();
            var workflowPayload = mapOf(
                "incident_id",
                incident.incidentId(),
                "approval_id",
                approval.approvalId(),
                "approved_action",
                approval.approvedAction(),
                "approved_params",
                approval.approvedParams() == null
                    ? Map.of()
                    : approval.approvedParams(),
                "approved_params_hash",
                approval.approvedParamsHash(),
                "operator",
                envelope.operator(),
                "target",
                incident.target(),
                "machine_id",
                incident.machineId(),
                "requested_at",
                Timestamps.isoformatZ(now)
            );
            var target =
                incident.machineId() != null
                        && !incident.machineId().isEmpty()
                    ? incident.machineId()
                    : incident.target();
            approvalJob = jobService.createJob(
                approval.approvedAction(),
                target,
                approval.approvedParams() == null
                    ? Map.of()
                    : approval.approvedParams(),
                incident.incidentId(),
                null,
                "approval",
                envelope.operator() == null
                        || envelope.operator().isEmpty()
                    ? "operator"
                    : envelope.operator(),
                "medium",
                "approval:" + approval.approvalId()
            );
            workflow = triggerRecoveryWorkflow(workflowPayload);
            addEvent(
                resultingIncident,
                "recovery_workflow_requested",
                "approval",
                mapOf(
                    "approval_id",
                    approval.approvalId(),
                    "approved_action",
                    approval.approvedAction(),
                    "approved_params_hash",
                    approval.approvedParamsHash()
                ),
                workflow,
                "system",
                envelope.actionId(),
                Timestamps.utcNow()
            );
        } else if ("reject".equals(envelope.decision())) {
            if (!incident.status().equals("AWAITING_HUMAN")) {
                throw new ApiError(
                    ErrorCode.INVALID_STATE_TRANSITION,
                    "Incident must be AWAITING_HUMAN to reject, current status is "
                        + incident.status()
                );
            }
            approval = approval.withDecision(
                "rejected",
                envelope.operator(),
                now,
                approval.reason(),
                approval.approvedParamsHash(),
                approval.approvedParams()
            );
            repository.updateApproval(approval);
            emitApprovalDecision(
                approval,
                "rejected",
                envelope.operator(),
                envelope.actionId(),
                null,
                now
            );
            var transition = applyTransition(
                incident,
                IncidentStatus.ESCALATED,
                envelope.operator(),
                envelope.actionId(),
                mapOf(
                    "approval_id",
                    approval.approvalId(),
                    "reason",
                    "rejected via callback",
                    "source",
                    envelope.source()
                ),
                mapOf("approval_decision", "rejected"),
                "approval_rejected"
            );
            resultingIncident = transition.incident();
            event = transition.event();
        } else if ("takeover".equals(envelope.decision())) {
            requireNotClosed(incident);
            approval = approval.withDecision(
                "takeover",
                envelope.operator(),
                now,
                approval.reason(),
                approval.approvedParamsHash(),
                approval.approvedParams()
            );
            repository.updateApproval(approval);
            emitApprovalDecision(
                approval,
                "takeover",
                envelope.operator(),
                envelope.actionId(),
                null,
                now
            );
            resultingIncident = incident.withUpdatedAt(now);
            repository.updateIncident(resultingIncident);
            event = addEvent(
                resultingIncident,
                "human_takeover",
                "approval",
                mapOf(
                    "approval_id",
                    approval.approvalId(),
                    "action_id",
                    envelope.actionId(),
                    "source",
                    envelope.source()
                ),
                mapOf(
                    "operator",
                    envelope.operator(),
                    "status",
                    incident.status()
                ),
                envelope.operator(),
                envelope.actionId(),
                now
            );
        } else if ("close".equals(envelope.decision())) {
            requireNotClosed(incident);
            approval = approval.withDecision(
                "closed",
                envelope.operator(),
                now,
                approval.reason(),
                approval.approvedParamsHash(),
                approval.approvedParams()
            );
            repository.updateApproval(approval);
            emitApprovalDecision(
                approval,
                "closed",
                envelope.operator(),
                envelope.actionId(),
                null,
                now
            );
            var resolution = mapOf(
                "summary",
                "manual close via signed callback",
                "manual_close",
                true,
                "operator",
                envelope.operator(),
                "health_check",
                null,
                "request_id",
                envelope.actionId(),
                "resolved_at",
                Timestamps.isoformatZ(now)
            );
            var withResolution = incident.withResolution(resolution, now);
            repository.updateIncident(withResolution);
            var transition = applyTransition(
                withResolution,
                IncidentStatus.CLOSED,
                envelope.operator(),
                envelope.actionId(),
                mapOf("manual_close", true, "source", envelope.source()),
                mapOf("resolution", resolution),
                "incident_closed_manually"
            );
            resultingIncident = transition.incident();
            event = transition.event();
        } else {
            throw new ApiError(
                ErrorCode.UNSUPPORTED_DECISION,
                "Unsupported decision: " + envelope.decision()
            );
        }
        var response = callbackResult(
            resultingIncident,
            approval,
            envelope.decision(),
            envelope.operator(),
            event,
            workflow,
            approvalJob
        );
        try {
            repository.insertCallbackDelivery(
                new CallbackDeliveryRecord(
                    0,
                    envelope.actionId(),
                    envelope.decision(),
                    resultingIncident.incidentId(),
                    payloadHash(response),
                    response,
                    now,
                    now
                )
            );
        } catch (DataIntegrityViolationException exception) {
            throw new ApiError(
                ErrorCode.ACTION_ALREADY_DECIDED,
                "Callback was processed concurrently"
            );
        }
        return new CallbackOutcome(response, false);
    }

    private Map<String, Object> callbackResult(
        IncidentRecord incident,
        IncidentApprovalRecord approval,
        String decision,
        String operator,
        IncidentEventRecord event,
        Map<String, Object> workflow,
        Map<String, Object> job
    ) {
        var response = incidentToMap(incident);
        response.put("approval", approvalToMap(approval));
        response.put("operator", operator);
        response.put("decision", decision);
        response.put("idempotent", false);
        if (event != null) {
            response.put("event", eventToMap(event));
        }
        if (workflow != null) {
            response.put("recovery_workflow", workflow);
        }
        if (job != null) {
            response.put("job", job);
        }
        return response;
    }

    // ------------------------------------------------------------------ AI diagnosis & guidance

    public Map<String, Object> recordAiDiagnosis(
        String incidentId,
        Map<String, Object> payload
    ) {
        var body = new LinkedHashMap<String, Object>();
        if (payload != null) {
            body.putAll(payload);
        }
        boolean hasGuidanceRequestId = body.containsKey("guidance_request_id");
        Object suppliedGuidanceRequestId = body.remove("guidance_request_id");
        return database.inTransaction(() -> {
            var incident = findIncident(incidentId);
            var guidance = incident.triageGuidance();
            var currentGuidanceRequestId = guidance != null
                && guidance.get("request_id") != null
                ? String.valueOf(guidance.get("request_id"))
                : "";
            if (hasGuidanceRequestId
                && !java.util.Objects.equals(
                    suppliedGuidanceRequestId == null
                        ? null
                        : String.valueOf(suppliedGuidanceRequestId),
                    currentGuidanceRequestId
                )) {
                throw new ApiError(
                    ErrorCode.STALE_DIAGNOSIS,
                    "AI diagnosis belongs to a stale guidance round",
                    Map.of(
                        "current_guidance_request_id",
                        currentGuidanceRequestId
                    )
                );
            }
            if (!incident.status().equals("AI_ANALYZING")) {
                throw new ApiError(
                    ErrorCode.INVALID_STATE_TRANSITION,
                    "Incident must be AI_ANALYZING to record AI diagnosis, current status is "
                        + incident.status()
                );
            }
            var policy = aiPolicy.review(body, incident.incidentId());
            var now = Timestamps.utcNow();
            var updated = incident.withAiDiagnosis(policy.output(), now);
            repository.updateIncident(updated);
            var output = policy.output();
            var diagnosisEvent = addEvent(
                updated,
                "ai_diagnosis_received",
                "ai",
                mapOf(
                    "provider",
                    settings.aiProvider(),
                    "agent_id",
                    settings.openclawAgentId()
                ),
                mapOf(
                    "proposed_action",
                    output.get("proposed_action"),
                    "risk_level",
                    policy.riskLevel(),
                    "require_human",
                    policy.requireHuman(),
                    "auto_executable",
                    policy.autoExecutable(),
                    "confidence",
                    output.get("confidence")
                ),
                "system",
                null,
                now
            );
            IncidentApprovalRecord approval = null;
            Map<String, Object> autoJob = null;
            TransitionResult transition;
            String nextStatus;
            var proposedAction = String.valueOf(output.get("proposed_action"));
            if (policy.autoExecutable()) {
                transition = applyTransition(
                    updated,
                    IncidentStatus.REMEDIATING,
                    "system",
                    null,
                    mapOf(
                        "risk_level",
                        policy.riskLevel(),
                        "auto_executable",
                        true
                    ),
                    null,
                    "status_transition"
                );
                var proposedParams = mapOrEmpty(output.get("proposed_params"));
                autoJob = jobService.createJob(
                    proposedAction,
                    updated.machineId() != null && !updated.machineId().isEmpty()
                        ? updated.machineId()
                        : updated.target(),
                    proposedParams,
                    incident.incidentId(),
                    null,
                    "ai",
                    "system",
                    policy.riskLevel(),
                    "ai:" + incident.incidentId() + ":" + transition.event().id()
                );
                nextStatus = "REMEDIATING";
            } else {
                var boundParams = mapOrNull(output.get("proposed_params"));
                var boundHash = boundParams != null
                    ? ApprovalParamsHash.paramsHash(boundParams)
                    : UNBOUND_PARAMS_HASH;
                transition = applyTransition(
                    updated,
                    IncidentStatus.AWAITING_HUMAN,
                    "system",
                    null,
                    mapOf(
                        "risk_level",
                        policy.riskLevel(),
                        "require_human",
                        true,
                        "proposed_action",
                        proposedAction
                    ),
                    null,
                    "status_transition"
                );
                approval = createPendingApproval(
                    transition.incident(),
                    null,
                    proposedAction,
                    boundHash,
                    boundParams,
                    now.plus(DEFAULT_APPROVAL_TTL),
                    "approval"
                );
                nextStatus = "AWAITING_HUMAN";
            }
            var response = incidentToMap(transition.incident());
            response.put("event", eventToMap(diagnosisEvent));
            response.put("transition_event", eventToMap(transition.event()));
            response.put("approval", approval == null ? null : approvalToMap(approval));
            response.put("job", autoJob);
            response.put("policy", policy.metadata());
            response.put("next_status", nextStatus);
            response.put("idempotent", false);
            return response;
        });
    }

    public Map<String, Object> provideTriageGuidance(
        String incidentId,
        TriageGuidanceRequest request
    ) {
        var payload = mapOf(
            "request_id",
            request.requestId(),
            "operator",
            request.operator(),
            "guidance",
            request.guidance()
        );
        var scope = "guidance:" + incidentId;
        return database.inTransaction(() -> {
            var replay = readIdempotency(scope, request.requestId(), payload);
            if (replay != null) {
                return replay;
            }
            var incident = findIncident(incidentId);
            requireNotClosed(incident);
            var now = Timestamps.utcNow();
            var operator = request.operator() == null || request.operator().isEmpty()
                ? "system"
                : request.operator();
            var guidanceText = Redactor.redactText(request.guidance(), 2000);
            if (guidanceText == null || guidanceText.isEmpty()) {
                throw new ApiError(
                    ErrorCode.VALIDATION_ERROR,
                    "guidance must not be empty"
                );
            }
            var previousStatus = incident.status();
            for (var approval : repository.listApprovals(incident.incidentId())) {
                if (!approval.decision().equals("pending")) {
                    continue;
                }
                var superseded = approval.withDecision(
                    "superseded",
                    approval.approvedBy(),
                    now,
                    "superseded by operator triage guidance",
                    approval.approvedParamsHash(),
                    approval.approvedParams()
                );
                repository.updateApproval(superseded);
                emitApprovalDecision(
                    superseded,
                    "superseded",
                    operator,
                    request.requestId(),
                    superseded.reason(),
                    now
                );
            }
            var guidance = new LinkedHashMap<String, Object>();
            guidance.put("guidance", guidanceText);
            guidance.put("operator", operator);
            guidance.put("request_id", request.requestId());
            guidance.put("requested_at", Timestamps.isoformatZ(now));
            guidance.put("previous_status", previousStatus);
            guidance.put(
                "history",
                guidanceHistory(
                    incident.triageGuidance(),
                    incident.aiDiagnosis(),
                    previousStatus
                )
            );
            var withGuidance = incident.withTriageGuidance(guidance, now);
            repository.updateIncident(withGuidance);
            TransitionResult transition = null;
            if (!withGuidance.status().equals("AI_ANALYZING")) {
                transition = applyTransition(
                    withGuidance,
                    IncidentStatus.AI_ANALYZING,
                    operator,
                    request.requestId(),
                    mapOf("reason", "operator triage guidance"),
                    null,
                    "status_transition"
                );
            }
            var finalIncident = transition == null
                ? withGuidance
                : transition.incident();
            var guidanceEvent = addEvent(
                finalIncident,
                "operator_guidance",
                "human",
                mapOf(
                    "operator",
                    operator,
                    "request_id",
                    request.requestId(),
                    "previous_status",
                    previousStatus
                ),
                mapOf("guidance", guidanceText, "status", "AI_ANALYZING"),
                operator,
                request.requestId(),
                now
            );
            var response = incidentToMap(finalIncident);
            response.put("event", eventToMap(guidanceEvent));
            response.put(
                "transition_event",
                transition == null ? null : eventToMap(transition.event())
            );
            response.put("idempotent", false);
            writeIdempotency(
                scope,
                request.requestId(),
                payload,
                response,
                200
            );
            return response;
        });
    }

    private static Map<String, Object> mapOrNull(Object value) {
        if (!(value instanceof Map<?, ?> map)) {
            return null;
        }
        var result = new LinkedHashMap<String, Object>();
        map.forEach((key, item) -> result.put(String.valueOf(key), item));
        return result;
    }

    private static Map<String, Object> mapOrEmpty(Object value) {
        var map = mapOrNull(value);
        return map == null ? Map.of() : map;
    }

    private static Object boundedRedaction(Object value, int limit) {
        if (value == null) {
            return "";
        }
        if (value instanceof Map<?, ?> || value instanceof java.util.Collection<?>) {
            return Redactor.redactData(value, limit, 8, 50);
        }
        var text = Redactor.redactText(String.valueOf(value), limit);
        return text == null || text.isEmpty() ? "" : text;
    }

    private static Map<String, Object> diagnosisSnapshot(
        Object diagnosis
    ) {
        if (!(diagnosis instanceof Map<?, ?> raw)) {
            return null;
        }
        var diagnosisMap = new LinkedHashMap<String, Object>();
        raw.forEach((key, value) -> diagnosisMap.put(String.valueOf(key), value));
        var snapshot = new LinkedHashMap<String, Object>();
        for (var key : List.of("diagnosis", "recommendation", "reasoning_summary")) {
            if (diagnosisMap.get(key) != null) {
                snapshot.put(key, boundedRedaction(diagnosisMap.get(key), 1000));
            }
        }
        for (var key : List.of("proposed_action", "risk_level")) {
            if (diagnosisMap.get(key) != null) {
                snapshot.put(key, boundedRedaction(diagnosisMap.get(key), 128));
            }
        }
        var confidence = diagnosisMap.get("confidence");
        if (confidence instanceof Number && !(confidence instanceof Boolean)) {
            snapshot.put("confidence", confidence);
        }
        return snapshot.isEmpty() ? null : snapshot;
    }

    private static List<Map<String, Object>> guidanceHistory(
        Object previous,
        Object diagnosis,
        String previousStatus
    ) {
        var history = new ArrayList<Map<String, Object>>();
        var snapshot = diagnosisSnapshot(diagnosis);
        if (previous instanceof Map<?, ?> previousRaw) {
            var previousMap = new LinkedHashMap<String, Object>();
            previousRaw.forEach((key, value) ->
                previousMap.put(String.valueOf(key), value)
            );
            boolean unanswered = previousStatus != null
                ? previousStatus.equals("AI_ANALYZING")
                : "AI_ANALYZING".equals(previousMap.get("previous_status"));
            var answeredSnapshot = unanswered ? null : snapshot;
            var prior = previousMap.get("history");
            if (prior instanceof List<?> items) {
                var tail = items.subList(
                    Math.max(0, items.size() - MAX_GUIDANCE_HISTORY_ROUNDS),
                    items.size()
                );
                for (var item : tail) {
                    if (!(item instanceof Map<?, ?> itemRaw)) {
                        continue;
                    }
                    var itemMap = new LinkedHashMap<String, Object>();
                    itemRaw.forEach((key, value) ->
                        itemMap.put(String.valueOf(key), value)
                    );
                    history.add(
                        historyEntry(
                            itemMap.get("guidance"),
                            itemMap.get("operator"),
                            itemMap.get("request_id"),
                            itemMap.get("requested_at"),
                            itemMap.get("previous_status"),
                            diagnosisSnapshot(itemMap.get("ai_diagnosis"))
                        )
                    );
                }
            }
            history.add(
                historyEntry(
                    previousMap.get("guidance"),
                    previousMap.get("operator"),
                    previousMap.get("request_id"),
                    previousMap.get("requested_at"),
                    previousMap.get("previous_status"),
                    answeredSnapshot
                )
            );
        } else if (snapshot != null) {
            history.add(
                historyEntry("", "system", "", null, null, snapshot)
            );
        }
        return history.subList(
            Math.max(0, history.size() - MAX_GUIDANCE_HISTORY_ROUNDS),
            history.size()
        );
    }

    private static Map<String, Object> historyEntry(
        Object guidance,
        Object operator,
        Object requestId,
        Object requestedAt,
        Object previousStatus,
        Map<String, Object> diagnosis
    ) {
        var entry = new LinkedHashMap<String, Object>();
        entry.put("guidance", boundedRedaction(guidance, 2000));
        entry.put("operator", boundedRedaction(operator, 128));
        entry.put("request_id", boundedRedaction(requestId, 128));
        entry.put("requested_at", requestedAt);
        entry.put("previous_status", previousStatus);
        entry.put("ai_diagnosis", diagnosis);
        return entry;
    }

    private void emitApprovalDecision(
        IncidentApprovalRecord approval,
        String decision,
        String operator,
        String requestId,
        String reason,
        Instant now
    ) {
        repository.insertOutbox(
            "ApprovalDecided",
            "IncidentApproval",
            approval.approvalId(),
            mapOf(
                "incident_id",
                approval.incidentId(),
                "approval_id",
                approval.approvalId(),
                "decision",
                decision,
                "operator",
                operator,
                "request_id",
                requestId,
                "reason",
                reason
            ),
            now
        );
    }

    private Map<String, Object> triggerRecoveryWorkflow(
        Map<String, Object> payload
    ) {
        var url = settings.stackstormRecoveryWebhookUrl();
        if (url == null || url.isBlank()) {
            return mapOf("triggered", false, "reason", "not_configured");
        }
        try {
            var body = ApprovalParamsHash.canonicalJson(
                mapOf(
                    "workflow",
                    "approval_recovery",
                    "payload",
                    payload
                )
            );
            var builder = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .timeout(Duration.ofSeconds(5))
                .header("Content-Type", "application/json")
                .header("User-Agent", "aiops-incident-api/0.1")
                .POST(HttpRequest.BodyPublishers.ofString(body));
            if (settings.apiToken() != null && !settings.apiToken().isEmpty()) {
                builder.header("X-AIOPS-Webhook-Token", settings.apiToken());
            }
            var client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .build();
            var response = client.send(
                builder.build(),
                HttpResponse.BodyHandlers.discarding()
            );
            if (response.statusCode() >= 400) {
                return mapOf(
                    "triggered",
                    false,
                    "reason",
                    "upstream_error",
                    "status_code",
                    response.statusCode()
                );
            }
            return mapOf(
                "triggered",
                true,
                "status_code",
                response.statusCode(),
                "workflow",
                "approval_recovery"
            );
        } catch (Exception exception) {
            return mapOf(
                "triggered",
                false,
                "reason",
                "request_failed",
                "error_type",
                exception.getClass().getSimpleName()
            );
        }
    }

    private IncidentApprovalRecord createPendingApproval(
        IncidentRecord incident,
        String approvalId,
        String approvedAction,
        String approvedParamsHash,
        Map<String, Object> approvedParams,
        Instant expiresAt,
        String actionKind
    ) {
        var now = Timestamps.utcNow();
        var expiry = expiresAt == null ? now.plus(DEFAULT_APPROVAL_TTL) : expiresAt;
        if (!expiry.isAfter(now)) {
            throw new ApiError(
                ErrorCode.APPROVAL_EXPIRED,
                "Approval expiration must be in the future"
            );
        }
        var effectiveHash = approvedParamsHash == null || approvedParamsHash.isEmpty()
            ? UNBOUND_PARAMS_HASH
            : approvedParamsHash;
        var id = approvalId == null || approvalId.isEmpty()
            ? "apr-" + randomHex(8)
            : approvalId;
        var record = new IncidentApprovalRecord(
            0,
            id,
            incident.incidentId(),
            actionKind,
            approvedAction,
            effectiveHash,
            approvedParams,
            null,
            "pending",
            expiry,
            now,
            null,
            null,
            null,
            null
        );
        repository.insertApproval(record);
        var inserted = repository
            .findApprovalById(id)
            .orElseThrow(() -> new IllegalStateException("Approval insert failed"));
        repository.insertOutbox(
            "ApprovalRequested",
            "IncidentApproval",
            inserted.approvalId(),
            mapOf(
                "incident_id",
                incident.incidentId(),
                "approval_id",
                inserted.approvalId(),
                "approved_action",
                inserted.approvedAction(),
                "approved_params_hash",
                inserted.approvedParamsHash(),
                "action_kind",
                inserted.actionKind()
            ),
            now
        );
        return inserted;
    }

    private IncidentApprovalRecord validatePendingApproval(
        IncidentApprovalRecord approval,
        IncidentRecord incident,
        String action,
        String finalHash,
        Map<String, Object> params
    ) {
        if (!approval.incidentId().equals(incident.incidentId())) {
            throw new ApiError(
                ErrorCode.APPROVAL_BINDING_MISMATCH,
                "Approval is bound to a different incident"
            );
        }
        if (!approval.decision().equals("pending")) {
            throw new ApiError(
                ErrorCode.APPROVAL_ALREADY_DECIDED,
                "Approval decision is already " + approval.decision()
            );
        }
        if (!approval.expiresAt().isAfter(Timestamps.utcNow())) {
            throw new ApiError(
                ErrorCode.APPROVAL_EXPIRED,
                "Approval has expired"
            );
        }
        if (action != null && !approval.approvedAction().equals(action)) {
            throw new ApiError(
                ErrorCode.APPROVAL_BINDING_MISMATCH,
                "Approved action does not match the pending approval",
                Map.of("expected_action", approval.approvedAction())
            );
        }
        if (!approval.approvedParamsHash().equals(UNBOUND_PARAMS_HASH)) {
            if (finalHash != null
                && !finalHash.isEmpty()
                && !approval.approvedParamsHash().equals(finalHash)) {
                throw new ApiError(
                    ErrorCode.APPROVAL_BINDING_MISMATCH,
                    "Approved parameters hash does not match the pending approval"
                );
            }
            return approval;
        }
        if ((finalHash != null && !finalHash.isEmpty()) || params != null) {
            var updated = approval.withBinding(
                finalHash == null || finalHash.isEmpty()
                    ? approval.approvedParamsHash()
                    : finalHash,
                params != null ? params : approval.approvedParams()
            );
            repository.updateApproval(updated);
            return updated;
        }
        return approval;
    }

    // ------------------------------------------------------------------ transition

    public Map<String, Object> transitionIncident(
        String incidentId,
        TransitionRequest request
    ) {
        var payload = mapOf(
            "target_status",
            request.targetStatus(),
            "operator",
            request.operator(),
            "request_id",
            request.requestId(),
            "details",
            request.details(),
            "event_type",
            request.eventType(),
            "approval_id",
            request.approvalId(),
            "proposed_action",
            request.proposedAction(),
            "approved_params_hash",
            request.approvedParamsHash(),
            "approved_params",
            request.approvedParams(),
            "approval_expires_at",
            request.approvalExpiresAt() == null
                ? null
                : Timestamps.isoformatZ(request.approvalExpiresAt()),
            "reason",
            request.reason()
        );
        var scope = "transition:" + incidentId;
        if (request.requestId() != null) {
            var replay = readIdempotency(scope, request.requestId(), payload);
            if (replay != null) {
                return replay;
            }
        }
        return database.inTransaction(() ->
            transitionInTransaction(incidentId, request, payload, scope)
        );
    }

    private Map<String, Object> transitionInTransaction(
        String incidentId,
        TransitionRequest request,
        Map<String, Object> payload,
        String scope
    ) {
        var incident = findIncident(incidentId);
        var target = IncidentStatus.fromWire(request.targetStatus());
        if (target == IncidentStatus.CLOSED) {
            throw new ApiError(
                ErrorCode.BAD_REQUEST,
                "Use /resolve with health check or explicit manual_close to close an incident"
            );
        }
        IncidentStatus.validateTransition(
            IncidentStatus.fromWire(incident.status()),
            target
        );
        IncidentApprovalRecord approval = null;
        if (target == IncidentStatus.AWAITING_HUMAN) {
            var action = request.proposedAction();
            if ((action == null || action.isEmpty())
                && incident.aiDiagnosis() != null
                && incident.aiDiagnosis().get("proposed_action") instanceof String proposed) {
                action = proposed;
            }
            if (action == null || action.isEmpty()) {
                throw new ApiError(
                    ErrorCode.VALIDATION_ERROR,
                    "proposed_action is required when entering AWAITING_HUMAN"
                );
            }
            var binding = normalizeBinding(
                action,
                request.approvedParamsHash(),
                request.approvedParams()
            );
            if (request.approvalId() != null) {
                var existing = repository.findApprovalById(request.approvalId());
                if (existing.isPresent()) {
                    approval = validatePendingApproval(
                        existing.get(),
                        incident,
                        action,
                        binding.finalHash(),
                        binding.suppliedParams()
                    );
                } else {
                    approval = createPendingApproval(
                        incident,
                        request.approvalId(),
                        action,
                        binding.finalHash().isEmpty()
                            ? UNBOUND_PARAMS_HASH
                            : binding.finalHash(),
                        binding.suppliedParams(),
                        request.approvalExpiresAt(),
                        "approval"
                    );
                }
            } else {
                approval = createPendingApproval(
                    incident,
                    null,
                    action,
                    binding.finalHash().isEmpty()
                        ? UNBOUND_PARAMS_HASH
                        : binding.finalHash(),
                    binding.suppliedParams(),
                    request.approvalExpiresAt(),
                    "approval"
                );
            }
        }
        if (incident.status().equals("AWAITING_HUMAN")
            && target == IncidentStatus.REMEDIATING) {
            if (request.approvalId() == null || request.approvalId().isEmpty()) {
                throw new ApiError(
                    ErrorCode.APPROVAL_BINDING_MISMATCH,
                    "A valid approval is required to leave AWAITING_HUMAN"
                );
            }
            var bound = repository
                .findApprovalById(request.approvalId())
                .orElseThrow(() -> new ApiError(
                    ErrorCode.APPROVAL_BINDING_MISMATCH,
                    "Approval must be approved before starting remediation"
                ));
            if (!bound.decision().equals("approved")) {
                throw new ApiError(
                    ErrorCode.APPROVAL_BINDING_MISMATCH,
                    "Approval must be approved before starting remediation"
                );
            }
            if (!bound.expiresAt().isAfter(Timestamps.utcNow())) {
                throw new ApiError(
                    ErrorCode.APPROVAL_EXPIRED,
                    "Approval has expired"
                );
            }
            if (!bound.incidentId().equals(incident.incidentId())) {
                throw new ApiError(
                    ErrorCode.APPROVAL_BINDING_MISMATCH,
                    "Approval is bound to a different incident"
                );
            }
            if (request.proposedAction() != null
                && !request.proposedAction().isEmpty()
                && !request.proposedAction().equals(bound.approvedAction())) {
                throw new ApiError(
                    ErrorCode.APPROVAL_BINDING_MISMATCH,
                    "Action does not match the approved action"
                );
            }
            if (bound.approvedParamsHash().equals(UNBOUND_PARAMS_HASH)) {
                throw new ApiError(
                    ErrorCode.APPROVAL_BINDING_MISMATCH,
                    "Approval has no concrete approved parameters binding"
                );
            }
            var binding = normalizeBinding(
                request.proposedAction() == null
                    || request.proposedAction().isEmpty()
                    ? bound.approvedAction()
                    : request.proposedAction(),
                request.approvedParamsHash(),
                request.approvedParams()
            );
            if (!binding.finalHash().isEmpty()
                && !bound.approvedParamsHash().equals(binding.finalHash())) {
                throw new ApiError(
                    ErrorCode.APPROVAL_BINDING_MISMATCH,
                    "Approved parameters hash does not match"
                );
            }
        }
        var details = new LinkedHashMap<String, Object>();
        if (request.details() != null) {
            details.putAll(request.details());
        }
        if (request.approvalId() != null) {
            details.putIfAbsent("approval_id", request.approvalId());
        }
        if (request.reason() != null) {
            details.putIfAbsent("reason", request.reason());
        }
        var output = approval == null
            ? null
            : mapOf("approval", approvalToMap(approval));
        var eventType = request.eventType() == null
            ? "status_transition"
            : request.eventType();
        var transition = applyTransition(
            incident,
            target,
            request.operator(),
            request.requestId(),
            details,
            output,
            eventType
        );
        var response = incidentToMap(transition.incident());
        response.put("event", eventToMap(transition.event()));
        response.put("approval", approval == null ? null : approvalToMap(approval));
        response.put("idempotent", false);
        if (request.requestId() != null) {
            writeIdempotency(scope, request.requestId(), payload, response, 200);
        }
        return response;
    }

    // ------------------------------------------------------------------ helpers

    private IncidentRecord findIncident(String incidentId) {
        return repository
            .findIncidentById(incidentId)
            .orElseThrow(() -> new ApiError(
                ErrorCode.INCIDENT_NOT_FOUND,
                "Incident not found: " + incidentId
            ));
    }

    private void requireNotClosed(IncidentRecord incident) {
        if (incident.status().equals("CLOSED")) {
            throw new ApiError(
                ErrorCode.INCIDENT_ALREADY_CLOSED,
                "Incident is already closed"
            );
        }
        if (incident.status().equals("SUPPRESSED")) {
            throw new ApiError(
                ErrorCode.INVALID_STATE_TRANSITION,
                "Cannot modify a suppressed incident"
            );
        }
    }

    private IncidentEventRecord addEvent(
        IncidentRecord incident,
        String eventType,
        String stage,
        Object input,
        Object output,
        String operator,
        String requestId,
        Instant createdAt
    ) {
        var event = new IncidentEventRecord(
            0,
            incident.incidentId(),
            eventType,
            stage,
            redact(input),
            redact(output),
            operator == null || operator.isEmpty() ? "system" : operator,
            requestId,
            createdAt == null ? Timestamps.utcNow() : createdAt
        );
        long id = repository.insertEvent(event);
        return new IncidentEventRecord(
            id,
            event.incidentId(),
            event.eventType(),
            event.stage(),
            event.input(),
            event.output(),
            event.operator(),
            event.requestId(),
            event.createdAt()
        );
    }

    private record TransitionResult(
        IncidentRecord incident,
        IncidentEventRecord event
    ) {}

    private TransitionResult applyTransition(
        IncidentRecord incident,
        IncidentStatus target,
        String operator,
        String requestId,
        Map<String, Object> details,
        Map<String, Object> output,
        String eventType
    ) {
        var previous = incident.status();
        IncidentStatus.validateTransition(
            IncidentStatus.fromWire(previous),
            target
        );
        var now = Timestamps.utcNow();
        Instant closedAt = target == IncidentStatus.CLOSED
            ? now
            : incident.closedAt();
        var updated = incident.withStatus(target.name(), now, closedAt);
        repository.updateIncident(updated);
        var input = new LinkedHashMap<String, Object>();
        input.put("from", previous);
        input.put("to", target.name());
        if (details != null) {
            input.putAll(details);
        }
        var eventOutput = new LinkedHashMap<String, Object>();
        eventOutput.put("status", target.name());
        if (output != null) {
            eventOutput.putAll(output);
        }
        var event = addEvent(
            updated,
            eventType,
            STAGE_BY_STATUS.getOrDefault(target, "system"),
            input,
            eventOutput,
            operator,
            requestId,
            now
        );
        repository.insertOutbox(
            "IncidentTransitioned",
            "Incident",
            updated.incidentId(),
            mapOf(
                "incident_id",
                updated.incidentId(),
                "from_status",
                previous,
                "to_status",
                target.name(),
                "event_type",
                eventType,
                "operator",
                operator,
                "request_id",
                requestId,
                "details",
                details == null ? Map.of() : details,
                "output",
                output == null ? Map.of() : output
            ),
            now
        );
        return new TransitionResult(updated, event);
    }

    private record BindingResult(
        String action,
        String finalHash,
        Map<String, Object> suppliedParams
    ) {}

    private BindingResult normalizeBinding(
        String approvedAction,
        String suppliedHash,
        Map<String, Object> suppliedParams
    ) {
        String computed = suppliedParams == null
            ? null
            : ApprovalParamsHash.paramsHash(suppliedParams);
        String normalized = null;
        if (suppliedHash != null && !suppliedHash.isEmpty()) {
            try {
                normalized = ApprovalParamsHash.normalize(suppliedHash);
            } catch (IllegalArgumentException exception) {
                throw new ApiError(
                    ErrorCode.VALIDATION_ERROR,
                    exception.getMessage()
                );
            }
        }
        if (computed != null
            && normalized != null
            && !computed.equals(normalized)) {
            throw new ApiError(
                ErrorCode.APPROVAL_BINDING_MISMATCH,
                "approved_params_hash does not match approved_params"
            );
        }
        var finalHash = normalized != null ? normalized : computed;
        return new BindingResult(
            approvedAction,
            finalHash == null ? "" : finalHash,
            suppliedParams
        );
    }

    private Map<String, Object> readIdempotency(
        String scope,
        String key,
        Map<String, Object> payload
    ) {
        var fullKey = scope + ":" + key;
        var record = repository.findIdempotency(fullKey);
        if (record.isEmpty()) {
            return null;
        }
        if (!record.get().requestHash().equals(payloadHash(payload))) {
            throw new ApiError(
                ErrorCode.IDEMPOTENCY_CONFLICT,
                "The idempotency key was already used with a different request payload",
                Map.of("scope", scope)
            );
        }
        var response = new LinkedHashMap<String, Object>();
        if (record.get().responseJson() != null) {
            response.putAll(record.get().responseJson());
        }
        response.put("idempotent", true);
        return response;
    }

    private void writeIdempotency(
        String scope,
        String key,
        Map<String, Object> payload,
        Map<String, Object> response,
        int statusCode
    ) {
        var fullKey = scope + ":" + key;
        if (repository.findIdempotency(fullKey).isPresent()) {
            return;
        }
        try {
            repository.insertIdempotency(
                new IdempotencyRecord(
                    fullKey,
                    scope,
                    payloadHash(payload),
                    statusCode,
                    new LinkedHashMap<>(response),
                    Timestamps.utcNow()
                )
            );
        } catch (DataIntegrityViolationException exception) {
            throw new ApiError(
                ErrorCode.IDEMPOTENCY_CONFLICT,
                "Concurrent request with the same idempotency key"
            );
        }
    }

    private static String payloadHash(Map<String, Object> payload) {
        var canonical = ApprovalParamsHash.canonicalJson(payload);
        try {
            var digest = MessageDigest.getInstance("SHA-256")
                .digest(canonical.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is not available", exception);
        }
    }

    private record HealthCheck(boolean passed, Object payload) {}

    private HealthCheck healthCheckPassed(Object healthCheck) {
        if (healthCheck == null) {
            return new HealthCheck(false, null);
        }
        if (healthCheck instanceof Boolean bool) {
            return new HealthCheck(bool, mapOf("passed", bool));
        }
        if (healthCheck instanceof String text) {
            return new HealthCheck(
                HEALTH_PASS_WORDS.contains(text.strip().toLowerCase()),
                mapOf("status", text)
            );
        }
        if (healthCheck instanceof Map<?, ?> raw) {
            var map = new LinkedHashMap<String, Object>();
            raw.forEach((key, value) -> map.put(String.valueOf(key), value));
            for (var key : List.of("success", "passed", "ok", "healthy", "alive", "ready")) {
                if (map.get(key) instanceof Boolean bool) {
                    return new HealthCheck(bool, map);
                }
            }
            if (map.get("status") instanceof String status) {
                return new HealthCheck(
                    HEALTH_PASS_WORDS.contains(status.strip().toLowerCase()),
                    map
                );
            }
            for (var nestedKey : List.of("health_check", "result")) {
                var nested = map.get(nestedKey);
                if (nested instanceof Map<?, ?>
                    || nested instanceof Boolean
                    || nested instanceof String) {
                    return new HealthCheck(
                        healthCheckPassed(nested).passed(),
                        map
                    );
                }
            }
            return new HealthCheck(false, map);
        }
        return new HealthCheck(false, mapOf("raw", healthCheck));
    }

    private MaintenanceWindowRecord matchingWindow(
        IncidentCreate data,
        String machineId,
        Instant now
    ) {
        var alertName = data.alert().get("alert_name");
        for (var window : repository.listActiveWindows(now)) {
            if (window.machineId() != null
                && !window.machineId().isEmpty()
                && !window.machineId().equals(machineId)) {
                continue;
            }
            if (window.service() != null
                && !window.service().isEmpty()
                && !window.service().equals(data.service())) {
                continue;
            }
            if (window.alertName() != null
                && !window.alertName().isEmpty()
                && !window.alertName().equals(alertName)) {
                continue;
            }
            return window;
        }
        return null;
    }

    private Map<String, Object> windowToMap(MaintenanceWindowRecord window) {
        var map = new LinkedHashMap<String, Object>();
        map.put("window_id", window.windowId());
        map.put("name", window.name());
        map.put("machine_id", window.machineId());
        map.put("service", window.service());
        map.put("alert_name", window.alertName());
        map.put("starts_at", Timestamps.isoformatZ(window.startsAt()));
        map.put("ends_at", Timestamps.isoformatZ(window.endsAt()));
        map.put("reason", window.reason());
        map.put("active", window.active());
        return map;
    }

    private String resolveMachineId(
        IncidentCreate data,
        List<String> allowedMachineIds
    ) {
        String resolved;
        if (data.machineId() != null && !data.machineId().isEmpty()) {
            var machine = repository
                .findMachineByMachineId(data.machineId())
                .orElseThrow(() -> new ApiError(
                    ErrorCode.MACHINE_NOT_FOUND,
                    "Machine not found: " + data.machineId()
                ));
            if (!machine.enabled()) {
                throw new ApiError(
                    ErrorCode.MACHINE_DISABLED,
                    "Machine is disabled: " + machine.machineId()
                );
            }
            resolved = machine.machineId();
        } else {
            var machine = repository.resolveMachineByIdentifier(data.target());
            if (machine.isEmpty()) {
                if (allowedMachineIds != null) {
                    throw new ApiError(
                        ErrorCode.FORBIDDEN,
                        "Machine-scoped user requires an incident assigned to a machine in scope"
                    );
                }
                return null;
            }
            if (!machine.get().enabled()) {
                throw new ApiError(
                    ErrorCode.MACHINE_DISABLED,
                    "Machine is disabled: " + machine.get().machineId()
                );
            }
            resolved = machine.get().machineId();
        }
        if (allowedMachineIds != null && !allowedMachineIds.contains(resolved)) {
            throw new ApiError(
                ErrorCode.FORBIDDEN,
                "Machine is outside the user's machine scope: " + resolved,
                Map.of("machine_id", resolved)
            );
        }
        return resolved;
    }

    private static String alertStatus(IncidentCreate data) {
        var raw = data.alert().get("status");
        var text = raw == null ? "firing" : String.valueOf(raw);
        text = text.strip().toLowerCase();
        return text.isEmpty() ? "firing" : text;
    }

    private static String nextIncidentId(Instant now) {
        int year = now.atZone(ZoneOffset.UTC).getYear();
        return "INC-" + year + "-" + randomHex(5).toUpperCase();
    }

    private static String randomHex(int bytes) {
        var buffer = new byte[bytes];
        RANDOM.nextBytes(buffer);
        return HexFormat.of().formatHex(buffer);
    }

    private static Object redact(Object value) {
        return value == null ? null : Redactor.redactData(value);
    }

    private static Map<String, Object> mapOf(Object... pairs) {
        if (pairs.length % 2 != 0) {
            throw new IllegalArgumentException("mapOf requires even key/value pairs");
        }
        var map = new LinkedHashMap<String, Object>();
        for (int index = 0; index < pairs.length; index += 2) {
            map.put(String.valueOf(pairs[index]), pairs[index + 1]);
        }
        return map;
    }

    private static Map<String, Object> incidentToMap(IncidentRecord incident) {
        var map = new LinkedHashMap<String, Object>();
        map.put("incident_id", incident.incidentId());
        map.put("source", incident.source());
        map.put("service", incident.service());
        map.put("target", incident.target());
        map.put("machine_id", incident.machineId());
        map.put("severity", incident.severity());
        map.put("status", incident.status());
        map.put("fingerprint", incident.fingerprint());
        map.put("alert", incident.alert());
        map.put("triage_guidance", incident.triageGuidance());
        map.put("ai_diagnosis", incident.aiDiagnosis());
        map.put(
            "dsh_pi_permission_mode",
            DshPiPermissionMode.normalize(
                incident.dshPiPermissionMode(),
                DshPiPermissionMode.WORKSPACE_WRITE
            ).wireValue()
        );
        map.put("resolution", incident.resolution());
        map.put("occurred_at", Timestamps.isoformatZ(incident.occurredAt()));
        map.put("created_at", Timestamps.isoformatZ(incident.createdAt()));
        map.put("updated_at", Timestamps.isoformatZ(incident.updatedAt()));
        map.put("closed_at", Timestamps.isoformatZ(incident.closedAt()));
        map.put("duplicate_count", incident.dedupCount());
        map.put("dedup_count", incident.dedupCount());
        return map;
    }

    private static Map<String, Object> eventToMap(IncidentEventRecord event) {
        var map = new LinkedHashMap<String, Object>();
        map.put("id", event.id());
        map.put("incident_id", event.incidentId());
        map.put("event_type", event.eventType());
        map.put("stage", event.stage());
        map.put("input", event.input());
        map.put("output", event.output());
        map.put("operator", event.operator());
        map.put("request_id", event.requestId());
        map.put("created_at", Timestamps.isoformatZ(event.createdAt()));
        return map;
    }

    private static Map<String, Object> approvalToMap(
        IncidentApprovalRecord approval
    ) {
        var map = new LinkedHashMap<String, Object>();
        map.put("approval_id", approval.approvalId());
        map.put("incident_id", approval.incidentId());
        map.put("action_kind", approval.actionKind());
        map.put("approved_action", approval.approvedAction());
        map.put("approved_params_hash", approval.approvedParamsHash());
        map.put("approved_by", approval.approvedBy());
        map.put("decision", approval.decision());
        map.put("expires_at", Timestamps.isoformatZ(approval.expiresAt()));
        map.put("created_at", Timestamps.isoformatZ(approval.createdAt()));
        map.put("decided_at", Timestamps.isoformatZ(approval.decidedAt()));
        map.put("reason", approval.reason());
        map.put("notification_action_id", approval.notificationActionId());
        return map;
    }
}
