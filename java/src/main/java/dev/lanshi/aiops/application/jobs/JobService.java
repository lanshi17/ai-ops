package dev.lanshi.aiops.application.jobs;

import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import dev.lanshi.aiops.domain.incident.IncidentStatus;
import dev.lanshi.aiops.domain.time.Timestamps;
import dev.lanshi.aiops.contracts.JobClaimRequest;
import dev.lanshi.aiops.contracts.JobCompleteRequest;
import dev.lanshi.aiops.contracts.JobFailRequest;
import dev.lanshi.aiops.contracts.JobHeartbeatRequest;
import dev.lanshi.aiops.contracts.JobLogCreate;
import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.persistence.Database;
import dev.lanshi.aiops.infrastructure.persistence.IncidentEventRecord;
import dev.lanshi.aiops.infrastructure.persistence.IncidentRecord;
import dev.lanshi.aiops.infrastructure.persistence.IncidentRepository;
import dev.lanshi.aiops.infrastructure.persistence.JobLogRecord;
import dev.lanshi.aiops.infrastructure.persistence.JobRecord;
import dev.lanshi.aiops.infrastructure.security.ApprovalParamsHash;
import dev.lanshi.aiops.infrastructure.security.CallbackSigner;
import dev.lanshi.aiops.infrastructure.security.Redactor;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Service;

/**
 * Control-plane job creation with idempotency, redaction, logs and outbox.
 */
@Service
public final class JobService {

    private static final Set<String> ACTIVE_JOB_STATUSES = Set.of(
        "QUEUED",
        "CLAIMED",
        "RUNNING"
    );
    private static final Set<String> TERMINAL_JOB_STATUSES = Set.of(
        "SUCCEEDED",
        "FAILED",
        "CANCELED",
        "EXPIRED"
    );
    private static final Set<String> POLICY_REJECTION_CODES = Set.of(
        "NOT_REMEDIATION_ACTION",
        "INVALID_PARAMS",
        "AUTO_EXECUTION_DISABLED"
    );
    private static final SecureRandom RANDOM = new SecureRandom();

    private final Database database;
    private final IncidentRepository repository;
    private final Settings settings;

    public JobService(
        Database database,
        IncidentRepository repository,
        Settings settings
    ) {
        this.database = database;
        this.repository = repository;
        this.settings = settings;
    }

    public Map<String, Object> createJob(
        String action,
        String target,
        Map<String, Object> params,
        String incidentId,
        String machineId,
        String source,
        String requestedBy,
        String riskLevel,
        String idempotencyKey
    ) {
        if (idempotencyKey != null && !idempotencyKey.isEmpty()) {
            var existing = repository.findJobByIdempotencyKey(idempotencyKey);
            if (existing.isPresent()) {
                return jobToMap(existing.get());
            }
        }
        String resolvedMachineId = machineId;
        String resolvedTarget = target;
        var machine = repository.resolveMachineByIdentifier(target);
        if (resolvedMachineId == null && machine.isPresent()) {
            resolvedMachineId = machine.get().machineId();
            resolvedTarget = machine.get().machineId();
        } else if (machine.isPresent()
            && machine.get().machineId().equals(resolvedMachineId)) {
            resolvedTarget = machine.get().machineId();
        }
        if (resolvedMachineId != null && !resolvedMachineId.isEmpty()) {
            var row = repository.findMachineByMachineId(resolvedMachineId);
            if (row.isEmpty()) {
                throw new ApiError(
                    ErrorCode.MACHINE_NOT_FOUND,
                    "Machine not found: " + resolvedMachineId
                );
            }
            resolvedTarget = row.get().machineId();
        }
        var now = Timestamps.utcNow();
        var jobParams = params == null ? Map.<String, Object>of() : params;
        var redactedParams = redactMap(jobParams);
        var jobId = "JOB-" + now.atZone(ZoneOffset.UTC).getYear() + "-" + randomHex(6).toUpperCase();
        var record = new JobRecord(
            0,
            jobId,
            incidentId,
            resolvedMachineId,
            truncate(source == null ? "manual" : source, 32),
            action,
            resolvedTarget,
            redactedParams,
            ApprovalParamsHash.paramsHash(jobParams),
            riskLevel == null ? "medium" : riskLevel,
            "QUEUED",
            idempotencyKey,
            null,
            null,
            settings.jobLeaseSeconds(),
            0,
            settings.jobMaxAttempts(),
            truncate(requestedBy == null ? "system" : requestedBy, 128),
            null,
            null,
            null,
            null,
            now,
            now,
            null,
            null,
            null
        );
        repository.insertJob(record);
        repository.insertJobLog(
            jobId,
            incidentId,
            "info",
            Redactor.redactText("job queued", 2000),
            Redactor.redactData(mapOf(
                "source",
                source,
                "action",
                action,
                "target",
                resolvedTarget,
                "machine_id",
                resolvedMachineId
            )),
            now
        );
        repository.insertOutbox(
            "JobQueued",
            "Job",
            jobId,
            mapOf(
                "job_id",
                jobId,
                "incident_id",
                incidentId,
                "machine_id",
                resolvedMachineId,
                "action",
                action,
                "source",
                source
            ),
            now
        );
        return jobToMap(record);
    }

    public Map<String, Object> createJobCommitted(
        String action,
        String target,
        Map<String, Object> params,
        String incidentId,
        String machineId,
        String source,
        String requestedBy,
        String riskLevel,
        String idempotencyKey,
        Integer leaseSeconds,
        Integer maxAttempts
    ) {
        return database.inTransaction(() ->
            createJobWithOptions(
                action,
                target,
                params,
                incidentId,
                machineId,
                source,
                requestedBy,
                riskLevel,
                idempotencyKey,
                leaseSeconds,
                maxAttempts
            )
        );
    }

    private Map<String, Object> createJobWithOptions(
        String action,
        String target,
        Map<String, Object> params,
        String incidentId,
        String machineId,
        String source,
        String requestedBy,
        String riskLevel,
        String idempotencyKey,
        Integer leaseSeconds,
        Integer maxAttempts
    ) {
        if (leaseSeconds == null && maxAttempts == null) {
            return createJob(
                action,
                target,
                params,
                incidentId,
                machineId,
                source,
                requestedBy,
                riskLevel,
                idempotencyKey
            );
        }
        if (idempotencyKey != null && !idempotencyKey.isEmpty()) {
            var existing = repository.findJobByIdempotencyKey(idempotencyKey);
            if (existing.isPresent()) {
                return jobToMap(existing.get());
            }
        }
        String resolvedMachineId = machineId;
        String resolvedTarget = target;
        var machine = repository.resolveMachineByIdentifier(target);
        if (resolvedMachineId == null && machine.isPresent()) {
            resolvedMachineId = machine.get().machineId();
            resolvedTarget = machine.get().machineId();
        } else if (machine.isPresent()
            && machine.get().machineId().equals(resolvedMachineId)) {
            resolvedTarget = machine.get().machineId();
        }
        if (resolvedMachineId != null && !resolvedMachineId.isEmpty()) {
            var row = repository.findMachineByMachineId(resolvedMachineId);
            if (row.isEmpty()) {
                throw new ApiError(
                    ErrorCode.MACHINE_NOT_FOUND,
                    "Machine not found: " + resolvedMachineId
                );
            }
            resolvedTarget = row.get().machineId();
        }
        var now = Timestamps.utcNow();
        var jobParams = params == null ? Map.<String, Object>of() : params;
        var jobId = "JOB-" + now.atZone(ZoneOffset.UTC).getYear() + "-"
            + randomHex(6).toUpperCase();
        var record = new JobRecord(
            0,
            jobId,
            incidentId,
            resolvedMachineId,
            truncate(source == null ? "manual" : source, 32),
            action,
            resolvedTarget,
            redactMap(jobParams),
            ApprovalParamsHash.paramsHash(jobParams),
            riskLevel == null ? "medium" : riskLevel,
            "QUEUED",
            idempotencyKey,
            null,
            null,
            leaseSeconds != null && leaseSeconds > 0
                ? leaseSeconds
                : settings.jobLeaseSeconds(),
            0,
            maxAttempts != null && maxAttempts > 0
                ? maxAttempts
                : settings.jobMaxAttempts(),
            truncate(requestedBy == null ? "system" : requestedBy, 128),
            null,
            null,
            null,
            null,
            now,
            now,
            null,
            null,
            null
        );
        repository.insertJob(record);
        appendLog(
            record,
            "info",
            "job queued",
            mapOf(
                "source",
                source,
                "action",
                action,
                "target",
                resolvedTarget,
                "machine_id",
                resolvedMachineId
            ),
            now
        );
        repository.insertOutbox(
            "JobQueued",
            "Job",
            jobId,
            mapOf(
                "job_id",
                jobId,
                "incident_id",
                incidentId,
                "machine_id",
                resolvedMachineId,
                "action",
                action,
                "source",
                source
            ),
            now
        );
        return jobToMap(record);
    }

    // ------------------------------------------------------------------ queries

    public Map<String, Object> getJob(String jobId) {
        return jobToMap(findJob(jobId));
    }

    public Map<String, Object> listJobs(
        String status,
        String incidentId,
        String machineId,
        int limit,
        int offset
    ) {
        int cappedLimit = Math.max(1, Math.min(limit, 200));
        int cappedOffset = Math.max(0, offset);
        var rows = repository.listJobs(
            status,
            incidentId,
            machineId,
            cappedLimit,
            cappedOffset
        );
        var result = new LinkedHashMap<String, Object>();
        result.put("items", rows.stream().map(JobService::jobToMap).toList());
        result.put("limit", cappedLimit);
        result.put("offset", cappedOffset);
        return result;
    }

    // ------------------------------------------------------------------ claim / lease

    public Map<String, Object> claimJob(
        String machineId,
        JobClaimRequest request
    ) {
        return database.inTransaction(() -> {
            var now = Timestamps.utcNow();
            reclaimExpired(now);
            var machine = repository
                .findMachineIdentifiers(machineId)
                .orElseThrow(() -> new ApiError(
                    ErrorCode.MACHINE_NOT_FOUND,
                    "Machine not found: " + machineId
                ));
            if (!machine.enabled()) {
                throw new ApiError(
                    ErrorCode.MACHINE_DISABLED,
                    "Machine is disabled: " + machineId
                );
            }
            var identifiers = machine.allIdentifiers();
            int leaseSeconds = request != null
                && request.leaseSeconds() != null
                && request.leaseSeconds() > 0
                ? request.leaseSeconds()
                : settings.jobLeaseSeconds();
            for (int attempt = 0; attempt < 5; attempt++) {
                var candidate = repository.findClaimableJob(
                    machineId,
                    identifiers
                );
                if (candidate.isEmpty()) {
                    return mapOf("job", null);
                }
                var job = candidate.get();
                var leaseToken = generateLeaseToken();
                int updated = repository.claimJob(
                    job.jobId(),
                    machineId,
                    tokenHash(leaseToken),
                    now.plusSeconds(leaseSeconds),
                    leaseSeconds,
                    now
                );
                if (updated == 0) {
                    continue;
                }
                var claimed = findJob(job.jobId());
                var workerId = request == null ? null : request.workerId();
                appendLog(
                    claimed,
                    "info",
                    "job claimed",
                    mapOf(
                        "worker_id",
                        workerId,
                        "lease_seconds",
                        leaseSeconds,
                        "attempts",
                        claimed.attempts()
                    ),
                    now
                );
                repository.insertOutbox(
                    "JobClaimed",
                    "Job",
                    claimed.jobId(),
                    mapOf(
                        "job_id",
                        claimed.jobId(),
                        "machine_id",
                        machineId,
                        "worker_id",
                        workerId
                    ),
                    now
                );
                return mapOf("job", jobToMap(claimed, leaseToken));
            }
            return mapOf("job", null);
        });
    }

    public int reclaimExpired(Instant now) {
        return database.inTransaction(() -> {
            var expired = repository.listExpiredLeaseJobs(now);
            int count = 0;
            for (var job : expired) {
                String status;
                if (job.attempts() >= job.maxAttempts()) {
                    status = "EXPIRED";
                    appendLog(
                        job,
                        "error",
                        "lease expired and max attempts reached; job expired",
                        mapOf(
                            "attempts",
                            job.attempts(),
                            "max_attempts",
                            job.maxAttempts()
                        ),
                        now
                    );
                } else {
                    status = "QUEUED";
                    appendLog(
                        job,
                        "warning",
                        "lease expired; job requeued",
                        mapOf(
                            "attempts",
                            job.attempts(),
                            "max_attempts",
                            job.maxAttempts()
                        ),
                        now
                    );
                }
                repository.updateJob(job.withReclaimed(status, now));
                count++;
            }
            return count;
        });
    }

    public Map<String, Object> heartbeatJob(
        String jobId,
        JobHeartbeatRequest request
    ) {
        return database.inTransaction(() -> {
            var now = Timestamps.utcNow();
            var job = findJob(jobId);
            validateLease(job, request.leaseToken(), now, false);
            int leaseSeconds = request.leaseSeconds() != null
                && request.leaseSeconds() > 0
                ? request.leaseSeconds()
                : job.leaseSeconds() > 0
                    ? job.leaseSeconds()
                    : settings.jobLeaseSeconds();
            var status = job.status().equals("CLAIMED")
                ? "RUNNING"
                : job.status();
            var startedAt = job.startedAt() == null ? now : job.startedAt();
            var updated = job.withHeartbeat(
                now.plusSeconds(leaseSeconds),
                status,
                startedAt,
                now
            );
            repository.updateJob(updated);
            return jobToMap(updated);
        });
    }

    public Map<String, Object> completeJob(
        String jobId,
        JobCompleteRequest request
    ) {
        return database.inTransaction(() -> {
            var now = Timestamps.utcNow();
            var job = findJob(jobId);
            validateLease(job, request.leaseToken(), now, false);
            var result = redactMap(request.result());
            var updated = job.withFinished(
                "SUCCEEDED",
                result,
                null,
                request.exitCode(),
                request.logSummary(),
                now,
                now
            );
            repository.updateJob(updated);
            appendLog(
                updated,
                "info",
                request.logSummary() == null || request.logSummary().isEmpty()
                    ? "job succeeded"
                    : request.logSummary(),
                mapOf(
                    "exit_code",
                    request.exitCode(),
                    "duration_ms",
                    request.durationMs()
                ),
                now
            );
            repository.insertOutbox(
                "JobCompleted",
                "Job",
                updated.jobId(),
                mapOf(
                    "job_id",
                    updated.jobId(),
                    "incident_id",
                    updated.incidentId(),
                    "action",
                    updated.action(),
                    "exit_code",
                    request.exitCode()
                ),
                now
            );
            applyIncidentResult(
                updated,
                true,
                request.result() == null ? Map.of() : request.result(),
                null,
                request.exitCode(),
                request.durationMs(),
                "job-" + updated.jobId()
            );
            return jobToMap(updated);
        });
    }

    public Map<String, Object> failJob(
        String jobId,
        JobFailRequest request
    ) {
        return database.inTransaction(() -> {
            var now = Timestamps.utcNow();
            var job = findJob(jobId);
            validateLease(job, request.leaseToken(), now, false);
            Map<String, Object> errorPayload;
            if (request.error() instanceof Map<?, ?> map) {
                var raw = new LinkedHashMap<String, Object>();
                map.forEach((key, value) -> raw.put(String.valueOf(key), value));
                errorPayload = redactMap(raw);
            } else {
                errorPayload = mapOf(
                    "message",
                    Redactor.redactText(String.valueOf(request.error()), 500)
                );
            }
            var result = redactMap(request.result());
            var updated = job.withFinished(
                "FAILED",
                result,
                errorPayload,
                request.exitCode(),
                request.logSummary(),
                now,
                now
            );
            repository.updateJob(updated);
            var defaultMessage = "job failed: "
                + (errorPayload.get("code") != null
                    ? errorPayload.get("code")
                    : errorPayload.get("message") != null
                        ? errorPayload.get("message")
                        : "error");
            appendLog(
                updated,
                "error",
                request.logSummary() == null || request.logSummary().isEmpty()
                    ? defaultMessage
                    : request.logSummary(),
                mapOf(
                    "exit_code",
                    request.exitCode(),
                    "duration_ms",
                    request.durationMs(),
                    "error",
                    errorPayload
                ),
                now
            );
            repository.insertOutbox(
                "JobFailed",
                "Job",
                updated.jobId(),
                mapOf(
                    "job_id",
                    updated.jobId(),
                    "incident_id",
                    updated.incidentId(),
                    "action",
                    updated.action(),
                    "error",
                    errorPayload
                ),
                now
            );
            applyIncidentResult(
                updated,
                false,
                request.result() == null ? Map.of() : request.result(),
                errorPayload,
                request.exitCode(),
                request.durationMs(),
                "job-" + updated.jobId()
            );
            return jobToMap(updated);
        });
    }

    public Map<String, Object> cancelJob(String jobId, String reason) {
        return database.inTransaction(() -> {
            var job = findJob(jobId);
            if (!ACTIVE_JOB_STATUSES.contains(job.status())) {
                throw new ApiError(
                    ErrorCode.JOB_STATE_INVALID,
                    "Job cannot be cancelled from " + job.status()
                );
            }
            var now = Timestamps.utcNow();
            var redactedReason = Redactor.redactText(
                reason == null || reason.isEmpty() ? "cancelled" : reason,
                500
            );
            var updated = job.withFinished(
                "CANCELED",
                job.result(),
                mapOf("reason", redactedReason),
                job.exitCode(),
                job.logSummary(),
                now,
                now
            );
            repository.updateJob(updated);
            appendLog(
                updated,
                "warning",
                "job canceled",
                mapOf("reason", redactedReason),
                now
            );
            return jobToMap(updated);
        });
    }

    public Map<String, Object> appendJobLog(
        String jobId,
        JobLogCreate request
    ) {
        return database.inTransaction(() -> {
            var now = Timestamps.utcNow();
            var job = findJob(jobId);
            validateLease(job, request.leaseToken(), now, false);
            var log = appendLog(
                job,
                request.level(),
                request.message(),
                request.data() == null || request.data().isEmpty()
                    ? null
                    : request.data(),
                now
            );
            repository.updateJob(job.withUpdatedAt(now));
            return logToMap(log);
        });
    }

    public Map<String, Object> listLogs(
        String jobId,
        long afterId,
        int limit
    ) {
        findJob(jobId);
        int cappedLimit = Math.max(1, Math.min(limit, 500));
        var items = repository
            .listJobLogs(jobId, Math.max(0, afterId), cappedLimit)
            .stream()
            .map(JobService::logToMap)
            .toList();
        var result = new LinkedHashMap<String, Object>();
        result.put("job_id", jobId);
        result.put("items", items);
        result.put("limit", cappedLimit);
        return result;
    }

    public Map<String, Object> listIncidentLogs(
        String incidentId,
        long afterId,
        int limit
    ) {
        int cappedLimit = Math.max(1, Math.min(limit, 500));
        var items = repository
            .listIncidentLogs(incidentId, Math.max(0, afterId), cappedLimit)
            .stream()
            .map(JobService::logToMap)
            .toList();
        var result = new LinkedHashMap<String, Object>();
        result.put("incident_id", incidentId);
        result.put("items", items);
        result.put("limit", cappedLimit);
        return result;
    }

    private JobRecord findJob(String jobId) {
        return repository
            .findJobByJobId(jobId)
            .orElseThrow(() -> new ApiError(
                ErrorCode.JOB_NOT_FOUND,
                "Job not found: " + jobId
            ));
    }

    private void validateLease(
        JobRecord job,
        String leaseToken,
        Instant now,
        boolean allowTerminal
    ) {
        if (leaseToken == null
            || leaseToken.isEmpty()
            || job.leaseTokenHash() == null
            || !CallbackSigner.constantTimeEqual(
                tokenHash(leaseToken),
                job.leaseTokenHash()
            )) {
            throw new ApiError(
                ErrorCode.JOB_LEASE_INVALID,
                "Job lease token does not match"
            );
        }
        if (!Set.of("CLAIMED", "RUNNING").contains(job.status())) {
            if (allowTerminal && TERMINAL_JOB_STATUSES.contains(job.status())) {
                throw new ApiError(
                    ErrorCode.JOB_STATE_INVALID,
                    "Job is already " + job.status()
                );
            }
            throw new ApiError(
                ErrorCode.JOB_STATE_INVALID,
                "Job is not active: " + job.status()
            );
        }
        if (job.leaseExpiresAt() == null || !job.leaseExpiresAt().isAfter(now)) {
            throw new ApiError(
                ErrorCode.JOB_LEASE_EXPIRED,
                "Job lease has expired"
            );
        }
    }

    private JobLogRecord appendLog(
        JobRecord job,
        String level,
        String message,
        Object data,
        Instant now
    ) {
        var redactedMessage = Redactor.redactText(message, 2000);
        Object redactedData = data == null ? null : Redactor.redactData(data);
        long id = repository.insertJobLog(
            job.jobId(),
            job.incidentId(),
            level,
            redactedMessage,
            redactedData,
            now
        );
        @SuppressWarnings("unchecked")
        Map<String, Object> dataMap = redactedData instanceof Map<?, ?> map
            ? (Map<String, Object>) map
            : null;
        return new JobLogRecord(
            id,
            job.jobId(),
            job.incidentId(),
            level,
            redactedMessage,
            dataMap,
            now
        );
    }

    private void applyIncidentResult(
        JobRecord job,
        boolean success,
        Map<String, Object> result,
        Map<String, Object> error,
        Integer exitCode,
        Integer durationMs,
        String requestId
    ) {
        if (job.incidentId() == null || job.incidentId().isEmpty()) {
            return;
        }
        var found = repository.findIncidentById(job.incidentId());
        if (found.isEmpty() || !found.get().status().equals("REMEDIATING")) {
            return;
        }
        var incident = found.get();
        var now = Timestamps.utcNow();
        addIncidentEvent(
            incident,
            "action_executed",
            "remediation",
            mapOf(
                "action",
                job.action(),
                "target",
                job.target(),
                "machine_id",
                incident.machineId(),
                "exit_code",
                exitCode,
                "duration_ms",
                durationMs
            ),
            mapOf(
                "success",
                success,
                "result",
                redactMap(result),
                "error",
                error == null ? null : error
            ),
            "system",
            requestId,
            now
        );
        var target = success
            ? IncidentStatus.VERIFYING
            : IncidentStatus.AI_ANALYZING;
        var transitioned = transitionIncidentRecord(
            incident,
            target,
            mapOf("action", job.action(), "success", success),
            null,
            "status_transition",
            "system",
            requestId,
            now
        );
        if (transitioned == null) {
            return;
        }
        if (!success) {
            var errorCode = error == null ? null : error.get("code");
            if (errorCode instanceof String code
                && POLICY_REJECTION_CODES.contains(code)) {
                transitionIncidentRecord(
                    transitioned,
                    IncidentStatus.ESCALATED,
                    mapOf(
                        "reason",
                        "job policy rejected",
                        "error_code",
                        code
                    ),
                    null,
                    "status_transition",
                    "system",
                    requestId,
                    now
                );
            }
            return;
        }
        Map<String, Object> healthMap;
        if (result.get("health_check") instanceof Map<?, ?> rawHealth) {
            var copy = new LinkedHashMap<String, Object>();
            rawHealth.forEach((key, value) ->
                copy.put(String.valueOf(key), value)
            );
            healthMap = copy;
        } else {
            healthMap = mapOf("healthy", true, "source", "action_wrapper");
        }
        boolean healthOk = !healthMap.containsKey("healthy")
            || Boolean.TRUE.equals(healthMap.get("healthy"))
            || (healthMap.get("healthy") instanceof String text
                && Boolean.parseBoolean(text));
        var healthRequestId = requestId + "-health";
        addIncidentEvent(
            transitioned,
            "health_check_reported",
            "verification",
            mapOf(
                "action",
                job.action(),
                "machine_id",
                incident.machineId()
            ),
            mapOf(
                "success",
                healthOk,
                "result",
                redactMap(healthMap),
                "error",
                null
            ),
            "system",
            healthRequestId,
            now
        );
        if (healthOk) {
            var resolution = mapOf(
                "summary",
                "health check passed",
                "manual_close",
                false,
                "operator",
                "system",
                "health_check",
                mapOf(
                    "action",
                    job.action(),
                    "success",
                    true,
                    "result",
                    healthMap
                ),
                "request_id",
                healthRequestId,
                "resolved_at",
                Timestamps.isoformatZ(now)
            );
            transitionIncidentRecord(
                transitioned.withResolution(resolution, now),
                IncidentStatus.CLOSED,
                mapOf("action", job.action(), "health_check", true),
                mapOf("resolution", resolution),
                "incident_resolved",
                "system",
                healthRequestId,
                now
            );
        } else {
            transitionIncidentRecord(
                transitioned,
                IncidentStatus.AI_ANALYZING,
                mapOf("action", job.action(), "health_check", false),
                null,
                "status_transition",
                "system",
                healthRequestId,
                now
            );
        }
    }

    private IncidentRecord transitionIncidentRecord(
        IncidentRecord incident,
        IncidentStatus target,
        Map<String, Object> details,
        Map<String, Object> output,
        String eventType,
        String operator,
        String requestId,
        Instant now
    ) {
        try {
            IncidentStatus.validateTransition(
                IncidentStatus.fromWire(incident.status()),
                target
            );
        } catch (ApiError error) {
            return null;
        }
        var previous = incident.status();
        var closedAt = target == IncidentStatus.CLOSED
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
        var stage = switch (target) {
            case REMEDIATING -> "remediation";
            case VERIFYING -> "verification";
            case AI_ANALYZING -> "ai";
            case AWAITING_HUMAN -> "approval";
            case CLOSED -> "resolution";
            case ESCALATED -> "escalation";
            case FAILED -> "failure";
            case SUPPRESSED -> "suppression";
            default -> "system";
        };
        addIncidentEvent(
            updated,
            eventType,
            stage,
            input,
            eventOutput,
            operator,
            requestId,
            now
        );
        return updated;
    }

    private void addIncidentEvent(
        IncidentRecord incident,
        String eventType,
        String stage,
        Object input,
        Object output,
        String operator,
        String requestId,
        Instant now
    ) {
        repository.insertEvent(
            new IncidentEventRecord(
                0,
                incident.incidentId(),
                eventType,
                stage,
                input == null ? null : Redactor.redactData(input),
                output == null ? null : Redactor.redactData(output),
                operator == null || operator.isEmpty() ? "system" : operator,
                requestId,
                now
            )
        );
    }

    private static Map<String, Object> jobToMap(
        JobRecord job,
        String leaseToken
    ) {
        var map = jobToMap(job);
        map.put("lease_token", leaseToken);
        return map;
    }

    private static Map<String, Object> logToMap(JobLogRecord log) {
        var map = new LinkedHashMap<String, Object>();
        map.put("id", log.id());
        map.put("job_id", log.jobId());
        map.put("incident_id", log.incidentId());
        map.put("level", log.level());
        map.put("message", log.message());
        map.put("data", log.data() == null ? Map.of() : log.data());
        map.put("created_at", Timestamps.isoformatZ(log.createdAt()));
        return map;
    }

    private static String generateLeaseToken() {
        var bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder()
            .withoutPadding()
            .encodeToString(bytes);
    }

    private static String tokenHash(String token) {
        try {
            var digest = MessageDigest.getInstance("SHA-256")
                .digest(token.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is not available", exception);
        }
    }

    public static Map<String, Object> jobToMap(JobRecord job) {
        var data = new LinkedHashMap<String, Object>();
        data.put("job_id", job.jobId());
        data.put("incident_id", job.incidentId());
        data.put("machine_id", job.machineId());
        data.put("source", job.source());
        data.put("action", job.action());
        data.put("target", job.target());
        data.put("params", job.params() == null ? Map.of() : job.params());
        data.put("params_hash", job.paramsHash());
        data.put("risk_level", job.riskLevel());
        data.put("status", job.status());
        data.put("attempts", job.attempts());
        data.put("max_attempts", job.maxAttempts());
        data.put("requested_by", job.requestedBy());
        data.put("result", job.result());
        data.put("error", job.error());
        data.put("exit_code", job.exitCode());
        data.put("log_summary", job.logSummary());
        data.put("lease_expires_at", Timestamps.isoformatZ(job.leaseExpiresAt()));
        data.put("created_at", Timestamps.isoformatZ(job.createdAt()));
        data.put("updated_at", Timestamps.isoformatZ(job.updatedAt()));
        data.put("claimed_at", Timestamps.isoformatZ(job.claimedAt()));
        data.put("started_at", Timestamps.isoformatZ(job.startedAt()));
        data.put("finished_at", Timestamps.isoformatZ(job.finishedAt()));
        return data;
    }

    private static String randomHex(int bytes) {
        var buffer = new byte[bytes];
        new java.security.SecureRandom().nextBytes(buffer);
        return HexFormat.of().formatHex(buffer);
    }

    private static String truncate(String value, int maxLength) {
        return value.length() <= maxLength ? value : value.substring(0, maxLength);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> redactMap(Map<String, Object> value) {
        var redacted = Redactor.redactData(value);
        if (redacted instanceof Map<?, ?> map) {
            var result = new LinkedHashMap<String, Object>();
            map.forEach((key, item) -> result.put(String.valueOf(key), item));
            return result;
        }
        return Map.of();
    }

    private static Map<String, Object> mapOf(Object... pairs) {
        var map = new LinkedHashMap<String, Object>();
        for (int index = 0; index < pairs.length; index += 2) {
            map.put(String.valueOf(pairs[index]), pairs[index + 1]);
        }
        return map;
    }
}
