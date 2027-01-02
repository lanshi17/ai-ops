package dev.lanshi.aiops.workers.triage;

import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.time.Timestamps;
import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.execution.action_wrapper.ActionCatalogLoader;
import dev.lanshi.aiops.infrastructure.execution.action_wrapper.ActionWrapper;
import dev.lanshi.aiops.infrastructure.execution.registry.ActionDefinition;
import dev.lanshi.aiops.infrastructure.execution.registry.ActionRegistry;
import dev.lanshi.aiops.infrastructure.execution.registry.ActionSchemaValidator;
import dev.lanshi.aiops.infrastructure.integrations.ai.AiDiagnosisClient;
import dev.lanshi.aiops.infrastructure.integrations.ai.AiDiagnosisResult;
import dev.lanshi.aiops.infrastructure.integrations.ai.AiPolicyService;
import dev.lanshi.aiops.infrastructure.integrations.ai.DshPiClient;
import dev.lanshi.aiops.infrastructure.integrations.ai.DshPiContext;
import dev.lanshi.aiops.infrastructure.integrations.ai.OpenClawAdapter;
import dev.lanshi.aiops.infrastructure.integrations.ai.OpenClawError;
import dev.lanshi.aiops.infrastructure.integrations.approvals.NotificationHubClient;
import dev.lanshi.aiops.infrastructure.integrations.approvals.NotificationError;
import dev.lanshi.aiops.infrastructure.integrations.approvals.NotificationTemplates;
import dev.lanshi.aiops.infrastructure.integrations.approvals.FeishuCardBuilder;
import dev.lanshi.aiops.infrastructure.integrations.approvals.FeishuClient;
import dev.lanshi.aiops.infrastructure.integrations.approvals.FeishuException;
import dev.lanshi.aiops.infrastructure.integrations.approvals.JdkApprovalHttpTransport;
import dev.lanshi.aiops.infrastructure.security.Redactor;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

/**
 * Host-side auto-triage worker core: diagnosis, approval/escalation
 * notification, retry backoff and resumable local state.
 */
public final class TriageWorker implements AutoCloseable {

    private static final List<String> CYCLE_STATUSES = List.of(
        "RECEIVED",
        "AI_ANALYZING"
    );
    private static final Set<String> QUOTA_RETRY_CODES = Set.of(
        "AI_QUOTA_EXHAUSTED",
        "AI_RATE_LIMITED"
    );
    private static final Set<String> RETRYABLE_AI_CODES = Set.of(
        "AI_INVALID_OUTPUT",
        "AI_EMPTY_RESPONSE"
    );

    @FunctionalInterface
    public interface NotificationSender {

        Map<String, Object> send(Map<String, Object> payload);
    }

    public interface ActionRunner extends AutoCloseable {

        ActionWrapper.Result run(Object payload);

        @Override
        default void close() {
            // Stateless test runners need no cleanup.
        }
    }

    @FunctionalInterface
    public interface FeishuCardSender {

        String sendCard(String chatId, Map<String, Object> card);
    }

    private final Settings settings;
    private final IncidentApiClient api;
    private final ActionRegistry registry;
    private final AiDiagnosisClient dshClient;
    private final NotificationSender notificationHub;
    private final TriageStateStore state;
    private final OpenClawAdapter adapter;
    private final ActionRunner actionRunner;
    private final FeishuCardSender feishuCardSender;

    public TriageWorker(
        Settings settings,
        IncidentApiClient api,
        ActionRegistry registry,
        AiDiagnosisClient dshClient,
        NotificationSender notificationHub,
        TriageStateStore state
    ) {
        this(
            settings,
            api,
            registry,
            dshClient,
            notificationHub,
            state,
            null,
            null
        );
    }

    public TriageWorker(
        Settings settings,
        IncidentApiClient api,
        ActionRegistry registry,
        AiDiagnosisClient dshClient,
        NotificationSender notificationHub,
        TriageStateStore state,
        ActionRunner actionRunner
    ) {
        this(
            settings,
            api,
            registry,
            dshClient,
            notificationHub,
            state,
            actionRunner,
            null
        );
    }

    public TriageWorker(
        Settings settings,
        IncidentApiClient api,
        ActionRegistry registry,
        AiDiagnosisClient dshClient,
        NotificationSender notificationHub,
        TriageStateStore state,
        ActionRunner actionRunner,
        FeishuCardSender feishuCardSender
    ) {
        this.settings = settings;
        this.api = api;
        this.registry = registry;
        this.dshClient = dshClient;
        this.notificationHub = notificationHub;
        this.state = state;
        this.actionRunner = actionRunner;
        this.feishuCardSender = feishuCardSender;
        this.adapter = new OpenClawAdapter(
            dshClient,
            new AiPolicyService(registry),
            settings
        );
    }

    public static TriageWorker fromSettings(Settings settings) {
        if (settings.apiToken() == null || settings.apiToken().isEmpty()) {
            throw new IllegalArgumentException(
                "AIOPS_API_TOKEN is required for the triage worker"
            );
        }
        if (
            settings.triageMachineId() == null
                || settings.triageMachineId().isEmpty()
        ) {
            throw new IllegalArgumentException(
                "AIOPS_TRIAGE_MACHINE_ID (or AIOPS_MACHINE_ID) is required for job dispatch"
            );
        }
        var registry = new ActionRegistry();
        for (var definition : ActionCatalogLoader.load(settings).values()) {
            registry.register(definition);
        }
        var dsh = new DshPiClient(
            settings.dshPiBin(),
            settings.dshPiHome(),
            settings.dshPiTimeoutSeconds(),
            settings.dshPiMaxOutputBytes(),
            registry.names(),
            registry.describe(),
            null,
            null,
            null
        );
        var api = new IncidentApiClient(
            settings.apiBaseUrl(),
            settings.apiToken()
        );
        var hub = new NotificationHubClient(
            settings.notificationHubUrl(),
            settings.notificationHubToken()
        );
        var state = new TriageStateStore(
            settings.triageStateDbPath()
        );
        state.pruneFinished(
            settings.triageStateRetentionDays(),
            null
        );
        var wrapper = new ActionWrapper(settings);
        return new TriageWorker(
            settings,
            api,
            registry,
            dsh,
            hub::send,
            state,
            actionRunner(wrapper)
        );
    }

    private static ActionRunner actionRunner(ActionWrapper wrapper) {
        return new ActionRunner() {
            @Override
            public ActionWrapper.Result run(Object payload) {
                return wrapper.execute(payload);
            }

            @Override
            public void close() {
                wrapper.close();
            }
        };
    }

    @Override
    public void close() {
        api.close();
        state.close();
        if (actionRunner != null) {
            actionRunner.close();
        }
        if (dshClient instanceof AutoCloseable closeable) {
            try {
                closeable.close();
            } catch (Exception ignored) {
                // Best-effort close.
            }
        }
    }

    public Map<String, Object> pollOnce(Instant now) {
        var current = now == null ? Timestamps.utcNow() : now;
        var summary = new LinkedHashMap<String, Object>();
        summary.put("pending", 0);
        summary.put("diagnosed", 0);
        summary.put("executed", 0);
        summary.put("awaiting_human", 0);
        summary.put("escalated", 0);
        summary.put("notified", 0);
        summary.put("retrying", 0);
        summary.put("errors", new ArrayList<Map<String, Object>>());
        resumePending(summary, current);
        processJobs(summary);
        var seen = new LinkedHashSet<String>();
        for (var status : CYCLE_STATUSES) {
            List<Map<String, Object>> incidents;
            try {
                incidents = api.listIncidents(status, 50);
            } catch (TriageApiError exception) {
                addError(summary, null, exception);
                continue;
            }
            for (var incident : incidents) {
                var incidentId = incident.get("incident_id");
                if (
                    !(incidentId instanceof String id)
                        || !seen.add(id)
                ) {
                    continue;
                }
                increment(summary, "pending");
                if (!isRecent(incident, current)) {
                    continue;
                }
                var currentState = state.get(id);
                if (
                    currentState != null
                        && "diagnosing".equals(
                            currentState.get("stage")
                        )
                        && !retryDue(currentState, current)
                ) {
                    continue;
                }
                if (
                    currentState != null
                        && Set.of(
                            "done",
                            "auto_execute",
                            "notify_approval",
                            "notify_escalation"
                        ).contains(currentState.get("stage"))
                        && !"AI_ANALYZING".equals(
                            incident.get("status")
                        )
                ) {
                    continue;
                }
                try {
                    diagnoseIncident(incident, summary);
                } catch (RuntimeException exception) {
                    addError(summary, id, exception);
                }
            }
        }
        processJobs(summary);
        processRecoveryFeedback(summary);
        return summary;
    }

    private void processJobs(Map<String, Object> summary) {
        var machineId = settings.triageMachineId();
        if (
            actionRunner == null
                || machineId == null
                || machineId.isEmpty()
        ) {
            return;
        }
        for (int index = 0; index < 10; index++) {
            Map<String, Object> response;
            try {
                response = api.claimJob(
                    machineId,
                    "triage-worker:" + machineId,
                    settings.jobLeaseSeconds()
                );
            } catch (TriageApiError exception) {
                addError(summary, "job-claim", exception);
                return;
            }
            var job = response.get("job") instanceof Map<?, ?> map
                ? toStringMap(map)
                : null;
            if (job == null) {
                return;
            }
            increment(summary, "jobs_claimed");
            executeJob(job, summary);
        }
    }

    private void executeJob(
        Map<String, Object> job,
        Map<String, Object> summary
    ) {
        var jobId = stringValue(job.get("job_id"));
        var leaseToken = stringValue(job.get("lease_token"));
        var action = job.get("action");
        var target = job.get("target");
        var incidentId = job.get("incident_id") instanceof String text
            ? text
            : null;
        var params = job.get("params") instanceof Map<?, ?> map
            ? toStringMap(map)
            : Map.<String, Object>of();
        if (
            jobId.isEmpty()
                || leaseToken.isEmpty()
                || !(action instanceof String actionName)
                || !(target instanceof String targetName)
        ) {
            @SuppressWarnings("unchecked")
            var errors = (List<Map<String, Object>>) summary.get("errors");
            var entry = new LinkedHashMap<String, Object>();
            entry.put("incident_id", incidentId);
            entry.put(
                "error",
                "claimed job is missing required fields"
            );
            errors.add(entry);
            return;
        }
        try {
            api.heartbeatJob(
                jobId,
                leaseToken,
                settings.jobLeaseSeconds()
            );
        } catch (TriageApiError exception) {
            addError(
                summary,
                incidentId == null ? jobId : incidentId,
                exception
            );
            return;
        }
        try {
            api.appendJobLog(
                jobId,
                leaseToken,
                "info",
                "worker started action " + actionName,
                mapOf(
                    "action",
                    actionName,
                    "target",
                    targetName,
                    "incident_id",
                    incidentId
                )
            );
        } catch (TriageApiError exception) {
            addError(
                summary,
                incidentId == null ? jobId : incidentId,
                exception
            );
        }
        if (!settings.triageExecuteActions()) {
            var error = mapOf(
                "code",
                "AUTO_EXECUTION_DISABLED",
                "message",
                "自动执行已禁用，Job 需要人工处理"
            );
            var failed = failJob(
                jobId,
                leaseToken,
                error,
                Map.of(),
                0,
                0,
                summary
            );
            notifyPolicyEscalation(
                incidentId,
                actionName,
                error,
                failed,
                summary
            );
            return;
        }
        var definition = registry.get(actionName).orElse(null);
        if (!isAutoRemediation(definition)) {
            var error = mapOf(
                "code",
                "NOT_REMEDIATION_ACTION",
                "message",
                "动作 " + actionName + " 不是可自动修复动作"
            );
            var failed = failJob(
                jobId,
                leaseToken,
                error,
                Map.of(),
                0,
                0,
                summary
            );
            notifyPolicyEscalation(
                incidentId,
                actionName,
                error,
                failed,
                summary
            );
            return;
        }
        var violations = ActionSchemaValidator.validate(
            definition.schema(),
            params
        );
        if (!violations.isEmpty()) {
            var error = mapOf(
                "code",
                "INVALID_PARAMS",
                "message",
                "动作 " + actionName + " 的参数未通过本地 Schema 校验"
            );
            var failed = failJob(
                jobId,
                leaseToken,
                error,
                Map.of(),
                0,
                0,
                summary
            );
            notifyPolicyEscalation(
                incidentId,
                actionName,
                error,
                failed,
                summary
            );
            return;
        }
        var payload = mapOf(
            "incident_id",
            incidentId == null ? "job-" + jobId : incidentId,
            "action",
            actionName,
            "target",
            targetName,
            "params",
            params
        );
        ActionWrapper.Result execution;
        try {
            execution = actionRunner.run(payload);
        } catch (RuntimeException exception) {
            execution = new ActionWrapper.Result(
                mapOf(
                    "success",
                    false,
                    "result",
                    Map.of(),
                    "error",
                    mapOf(
                        "code",
                        "EXECUTION_FAILED",
                        "message",
                        exception.getClass().getSimpleName()
                    ),
                    "duration_ms",
                    0
                ),
                6
            );
        }
        var output = execution.output() == null
            ? Map.<String, Object>of()
            : execution.output();
        var success = Boolean.TRUE.equals(output.get("success"));
        var resultData = output.get("result") instanceof Map<?, ?> map
            ? toStringMap(map)
            : Map.<String, Object>of();
        var durationMs = intValue(output.get("duration_ms"));
        if (success) {
            try {
                api.completeJob(
                    jobId,
                    leaseToken,
                    resultData,
                    execution.exitCode(),
                    durationMs,
                    Redactor.redactText(
                        "action=" + actionName + " success=true",
                        500
                    )
                );
            } catch (TriageApiError exception) {
                addError(
                    summary,
                    incidentId == null ? jobId : incidentId,
                    exception
                );
                return;
            }
            increment(summary, "jobs_completed");
            increment(summary, "executed");
            queueRecoveryFeedback(
                incidentId,
                jobId,
                actionName,
                targetName,
                summary
            );
            return;
        }
        var errorPayload = output.get("error") instanceof Map<?, ?> map
            ? toStringMap(map)
            : mapOf(
                "code",
                "EXECUTION_FAILED",
                "message",
                "action failed"
            );
        failJob(
            jobId,
            leaseToken,
            errorPayload,
            resultData,
            execution.exitCode(),
            durationMs,
            summary
        );
    }

    private boolean failJob(
        String jobId,
        String leaseToken,
        Map<String, Object> error,
        Map<String, Object> result,
        int exitCode,
        int durationMs,
        Map<String, Object> summary
    ) {
        try {
            api.failJob(
                jobId,
                leaseToken,
                error,
                result,
                exitCode,
                durationMs,
                Redactor.redactText(
                    "job=" + jobId + " error="
                        + error.getOrDefault("code", "FAILED"),
                    500
                )
            );
        } catch (TriageApiError exception) {
            addError(summary, jobId, exception);
            return false;
        }
        increment(summary, "jobs_failed");
        return true;
    }

    private void notifyPolicyEscalation(
        String incidentId,
        String action,
        Map<String, Object> error,
        boolean failed,
        Map<String, Object> summary
    ) {
        if (!failed || incidentId == null || incidentId.isEmpty()) {
            return;
        }
        escalateIncident(
            incidentId,
            "Job 动作 " + action + " 被本地策略拒绝: "
                + stringValue(error.get("message")),
            summary
        );
    }

    private static boolean isAutoRemediation(
        ActionDefinition definition
    ) {
        return definition != null
            && !definition.readOnly()
            && !"notify.send".equals(definition.name());
    }

    private void resumePending(
        Map<String, Object> summary,
        Instant current
    ) {
        for (var pending : state.pending()) {
            var incidentId = String.valueOf(
                pending.get("incident_id")
            );
            var stage = String.valueOf(pending.get("stage"));
            try {
                if ("diagnosing".equals(stage)) {
                    var incident = api.getIncident(incidentId);
                    var status = stringValue(incident.get("status"));
                    if (
                        "RECEIVED".equals(status)
                            || "AI_ANALYZING".equals(status)
                    ) {
                        if (!isRecent(incident, current)) {
                            escalateIncident(
                                incidentId,
                                "Incident 超出自动分诊时间窗，需要人工处理",
                                summary
                            );
                        } else if (retryDue(pending, current)) {
                            diagnoseIncident(incident, summary);
                        }
                    } else if ("AWAITING_HUMAN".equals(status)) {
                        var next = setState(
                            incidentId,
                            Map.of("stage", "notify_approval")
                        );
                        notifyApproval(next, summary);
                    } else if (
                        "REMEDIATING".equals(status)
                            && incident.get("ai_diagnosis") instanceof Map<?, ?> diagnosis
                    ) {
                        var next = setState(
                            incidentId,
                            mapOf(
                                "stage",
                                "auto_execute",
                                "action",
                                diagnosis.get("proposed_action"),
                                "target",
                                incident.get("target"),
                                "params",
                                diagnosis.get("proposed_params")
                            )
                        );
                        enqueueRemediationJob(
                            incidentId,
                            next.get("action"),
                            next.get("target"),
                            next.get("params"),
                            summary
                        );
                    } else if (
                        "CLOSED".equals(status)
                            || "SUPPRESSED".equals(status)
                    ) {
                        setState(
                            incidentId,
                            Map.of("stage", "done")
                        );
                    }
                } else if ("auto_execute".equals(stage)) {
                    enqueueRemediationJob(
                        incidentId,
                        pending.get("action"),
                        pending.get("target"),
                        pending.get("params"),
                        summary
                    );
                } else if ("notify_approval".equals(stage)) {
                    notifyApproval(pending, summary);
                } else if ("notify_escalation".equals(stage)) {
                    notifyEscalation(pending, summary);
                }
            } catch (RuntimeException exception) {
                addError(summary, incidentId, exception);
            }
        }
    }

    private void diagnoseIncident(
        Map<String, Object> incident,
        Map<String, Object> summary
    ) {
        var incidentId = String.valueOf(incident.get("incident_id"));
        var previous = state.get(incidentId);
        int retryAttempts = 0;
        String previousError = null;
        if (
            previous != null
                && "diagnosing".equals(previous.get("stage"))
        ) {
            retryAttempts = intValue(previous.get("attempts"));
            previousError = stringOrNull(previous.get("last_error"));
        }
        setState(
            incidentId,
            mapOf(
                "stage",
                "diagnosing",
                "attempts",
                retryAttempts,
                "last_error",
                previousError
            )
        );
        try {
            ensureAiAnalyzing(incident);
        } catch (TriageApiError exception) {
            addError(summary, incidentId, exception);
            return;
        }
        var guidance = incident.get("triage_guidance");
        var guidanceMap = guidance instanceof Map<?, ?> map
            ? map
            : Map.of();
        var guidanceRequestId = stringValue(
            guidanceMap.get("request_id")
        );
        var context = DshPiContext.buildIncidentContext(incident);
        try {
            var alert = incident.get("alert") instanceof Map<?, ?> map
                ? map
                : Map.of();
            var knowledge = api.searchKnowledge(
                stringValue(incident.get("service")),
                stringValue(alert.get("alert_name")),
                5
            );
            if (!knowledge.isEmpty()) {
                var selected = new ArrayList<Map<String, Object>>();
                for (var item : knowledge) {
                    var entry = new LinkedHashMap<String, Object>();
                    for (var key : List.of(
                        "entry_id",
                        "title",
                        "summary",
                        "action",
                        "content"
                    )) {
                        entry.put(key, item.get(key));
                    }
                    selected.add(entry);
                }
                context.put("knowledge", selected);
            }
        } catch (TriageApiError ignored) {
            // Knowledge enrichment is best-effort.
        }
        AiDiagnosisResult result = null;
        RuntimeException lastException = null;
        for (int attempt = 0; attempt < 2; attempt++) {
            increment(summary, "ai_calls");
            try {
                result = adapter.evaluate(context);
                break;
            } catch (RuntimeException exception) {
                lastException = exception;
                var code = errorCode(exception);
                if (
                    attempt == 0
                        && code != null
                        && RETRYABLE_AI_CODES.contains(code)
                ) {
                    continue;
                }
                break;
            }
        }
        if (result == null) {
            increment(summary, "ai_errors");
            var code = errorCode(lastException);
            var reason = lastException instanceof OpenClawError
                    || lastException instanceof ApiError
                ? "dsh-pi 诊断失败: " + code + ": "
                    + errorMessage(lastException)
                : "dsh-pi 诊断异常: "
                    + (lastException == null
                        ? "unknown error"
                        : lastException.getClass().getSimpleName()
                            + ": "
                            + errorSummary(
                                errorMessage(lastException)
                            ));
            if (code != null && QUOTA_RETRY_CODES.contains(code)) {
                int attempts = retryAttempts + 1;
                int maxAttempts = Math.max(
                    1,
                    settings.triageQuotaRetryMaxAttempts()
                );
                if (attempts < maxAttempts) {
                    double delay = retryDelaySeconds(attempts);
                    setState(
                        incidentId,
                        mapOf(
                            "stage",
                            "diagnosing",
                            "attempts",
                            attempts,
                            "last_error",
                            errorSummary(reason),
                            "reason",
                            String.format(
                                "dsh-pi 模型额度/限流失败，将在 %.0fs 后自动重试（连续失败 %d/%d 次）",
                                delay,
                                attempts,
                                maxAttempts
                            )
                        )
                    );
                    increment(summary, "retrying");
                    return;
                }
                reason += "（已连续 " + attempts
                    + " 次遇到额度/限流失败）";
            }
            escalateIncident(incidentId, reason, summary);
            return;
        }
        var output = result.output();
        var diagnosisPayload = new LinkedHashMap<String, Object>(
            output
        );
        diagnosisPayload.remove("guidance_request_id");
        if (!guidanceRequestId.isEmpty()) {
            diagnosisPayload.put(
                "guidance_request_id",
                guidanceRequestId
            );
        }
        Map<String, Object> written;
        try {
            written = api.recordDiagnosis(
                incidentId,
                diagnosisPayload
            );
        } catch (TriageApiError exception) {
            addError(summary, incidentId, exception);
            return;
        }
        increment(summary, "diagnosed");
        var nextStatus = stringValue(written.get("next_status"));
        var approval = written.get("approval") instanceof Map<?, ?> map
            ? map
            : null;
        var target = stringValue(incident.get("target"));
        if ("AWAITING_HUMAN".equals(nextStatus)) {
            increment(summary, "awaiting_human");
            var next = setState(
                incidentId,
                mapOf(
                    "stage",
                    "notify_approval",
                    "action",
                    output.get("proposed_action"),
                    "target",
                    target,
                    "params",
                    output.get("proposed_params"),
                    "approval_id",
                    approval == null
                        ? null
                        : approval.get("approval_id"),
                    "reason",
                    "dsh-pi 诊断需要人工审批",
                    "attempts",
                    0,
                    "last_error",
                    null
                )
            );
            notifyApproval(next, summary);
            return;
        }
        if ("REMEDIATING".equals(nextStatus)) {
            if (written.get("job") instanceof Map<?, ?>) {
                setState(
                    incidentId,
                    mapOf(
                        "stage",
                        "done",
                        "action",
                        output.get("proposed_action"),
                        "target",
                        target,
                        "params",
                        output.get("proposed_params"),
                        "reason",
                        "低风险修复已由控制面入队 Job",
                        "attempts",
                        0,
                        "last_error",
                        null
                    )
                );
                increment(summary, "jobs_queued");
                return;
            }
            enqueueRemediationJob(
                incidentId,
                output.get("proposed_action"),
                target,
                output.get("proposed_params"),
                summary
            );
            return;
        }
        escalateIncident(
            incidentId,
            "dsh-pi 诊断后的状态不可自动处理: " + nextStatus,
            summary
        );
    }

    String handleDshPiPermission(
        String incidentId,
        Map<String, Object> payload
    ) {
        var toolName = firstTruthyString(
            payload == null ? null : payload.get("toolName"),
            payload == null ? null : payload.get("tool_name"),
            "unknown"
        );
        var sessionId = payload == null
            ? null
            : firstTruthyString(
                payload.get("sessionId"),
                payload.get("session_id"),
                null
            );
        var callId = payload == null
            ? null
            : firstTruthyString(
                payload.get("callId"),
                payload.get("call_id"),
                null
            );
        var reason = payload == null
            ? null
            : firstTruthyString(payload.get("reason"), null);
        double timeoutSeconds = Math.max(
            1.0,
            settings.dshPiPermissionTimeoutSeconds()
        );
        double pollSeconds = Math.max(
            0.05,
            settings.dshPiPermissionPollSeconds()
        );
        Map<String, Object> current;
        try {
            current = api.createDshPiPermissionRequest(
                incidentId,
                sessionId,
                toolName,
                callId,
                reason,
                (int) Math.max(5, timeoutSeconds)
            );
        } catch (RuntimeException exception) {
            return "rejected";
        }
        var requestId = stringValue(current.get("request_id"));
        if (requestId.isEmpty()) {
            return "rejected";
        }
        long deadline = System.nanoTime()
            + (long) Math.ceil(timeoutSeconds * 1_000_000_000.0);
        while (true) {
            var status = firstTruthyString(
                current.get("status"),
                "pending"
            );
            if ("approved".equals(status)) {
                return "allowed-once";
            }
            if ("rejected".equals(status)) {
                return "rejected";
            }
            if (
                "expired".equals(status)
                    || "cancelled".equals(status)
            ) {
                return "cancelled";
            }
            double remaining = (deadline - System.nanoTime())
                / 1_000_000_000.0;
            if (remaining <= 0) {
                try {
                    api.decideDshPiPermissionRequest(
                        incidentId,
                        requestId,
                        "cancelled"
                    );
                } catch (RuntimeException ignored) {
                    // Best-effort cancellation.
                }
                return "cancelled";
            }
            try {
                TimeUnit.NANOSECONDS.sleep(
                    (long) Math.ceil(
                        Math.min(pollSeconds, remaining)
                            * 1_000_000_000.0
                    )
                );
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
                return "cancelled";
            }
            try {
                current = api.getDshPiPermissionRequest(
                    incidentId,
                    requestId
                );
            } catch (RuntimeException exception) {
                return "cancelled";
            }
        }
    }

    private void enqueueRemediationJob(
        String incidentId,
        Object actionValue,
        Object targetValue,
        Object paramsValue,
        Map<String, Object> summary
    ) {
        if (
            !(actionValue instanceof String action)
                || action.isEmpty()
        ) {
            escalateIncident(
                incidentId,
                "诊断后的修复动作未能进入 Job 队列，需要人工处理",
                summary
            );
            return;
        }
        var target = targetValue instanceof String text
            ? text
            : "";
        if (target.isEmpty()) {
            try {
                var incident = api.getIncident(incidentId);
                target = stringValue(incident.get("target"));
            } catch (TriageApiError exception) {
                addError(summary, incidentId, exception);
                return;
            }
        }
        var params = paramsValue instanceof Map<?, ?> map
            ? toStringMap(map)
            : Map.<String, Object>of();
        try {
            api.createJob(
                action,
                target,
                params,
                incidentId,
                null,
                "ai",
                "system",
                "medium",
                null
            );
        } catch (TriageApiError exception) {
            addError(summary, incidentId, exception);
            return;
        }
        setState(
            incidentId,
            mapOf(
                "stage",
                "done",
                "action",
                action,
                "target",
                target,
                "params",
                params,
                "reason",
                "修复动作已入队 Job",
                "attempts",
                0,
                "last_error",
                null
            )
        );
        increment(summary, "jobs_queued");
    }

    private void escalateIncident(
        String incidentId,
        String reason,
        Map<String, Object> summary
    ) {
        Map<String, Object> incident;
        try {
            incident = api.getIncident(incidentId);
        } catch (TriageApiError exception) {
            addError(summary, incidentId, exception);
            return;
        }
        var status = stringValue(incident.get("status"));
        if (
            "CLOSED".equals(status)
                || "SUPPRESSED".equals(status)
        ) {
            setState(
                incidentId,
                mapOf("stage", "done", "reason", reason)
            );
            return;
        }
        if ("RECEIVED".equals(status)) {
            try {
                transition(
                    incidentId,
                    "REMEDIATING",
                    requestId("triage-start", incidentId),
                    "auto-triage escalation"
                );
                status = "REMEDIATING";
            } catch (TriageApiError exception) {
                addError(summary, incidentId, exception);
                return;
            }
        }
        if (!"ESCALATED".equals(status)) {
            try {
                transition(
                    incidentId,
                    "ESCALATED",
                    requestId("triage-escalate", incidentId),
                    reason
                );
            } catch (TriageApiError exception) {
                if (!"INVALID_STATE_TRANSITION".equals(exception.code())) {
                    addError(summary, incidentId, exception);
                    return;
                }
            }
        }
        var next = setState(
            incidentId,
            mapOf(
                "stage",
                "notify_escalation",
                "reason",
                reason,
                "attempts",
                0,
                "last_error",
                null
            )
        );
        increment(summary, "escalated");
        notifyEscalation(next, summary);
    }

    private boolean notifyEscalation(
        Map<String, Object> currentState,
        Map<String, Object> summary
    ) {
        var incidentId = String.valueOf(
            currentState.get("incident_id")
        );
        try {
            var incident = api.getIncident(incidentId);
            var status = stringValue(incident.get("status"));
            if (!"ESCALATED".equals(status)) {
                setState(
                    incidentId,
                    mapOf(
                        "stage",
                        "done",
                        "last_error",
                        "incident status changed to " + status
                    )
                );
                return true;
            }
            var diagnosis = incident.get("ai_diagnosis") instanceof Map<?, ?> map
                ? toStringMap(map)
                : null;
            var reason = stringValue(currentState.get("reason"));
            if (reason.isEmpty()) {
                reason = "dsh-pi 未能安全处理该告警";
            }
            var action = currentState.get("action");
            if (feishuCardModeReady()) {
                var card = FeishuCardBuilder.buildTriageDiagnosticCard(
                    incident,
                    reason,
                    settings.dashboardUrl(),
                    diagnosis,
                    action == null ? null : String.valueOf(action)
                );
                var delivery = sendFeishuCard(card, null);
                bindFeishuThread(
                    incidentId,
                    delivery.chatId(),
                    delivery.messageId()
                );
            } else {
                var payload = NotificationTemplates.buildTriageEscalationNotification(
                    incident,
                    reason,
                    new NotificationTemplates.EscalationOptions(
                        settings.dashboardUrl(),
                        notificationChannel(),
                        diagnosis,
                        action == null ? null : String.valueOf(action)
                    )
                );
                notificationHub.send(payload);
            }
        } catch (RuntimeException exception) {
            var attempts = intValue(currentState.get("attempts")) + 1;
            setState(
                incidentId,
                mapOf(
                    "stage",
                    "notify_escalation",
                    "attempts",
                    attempts,
                    "last_error",
                    errorSummary(
                        exception.getClass().getSimpleName()
                            + ": " + errorMessage(exception)
                    )
                )
            );
            addError(summary, incidentId, exception);
            return false;
        }
        setState(
            incidentId,
            mapOf(
                "stage",
                "done",
                "attempts",
                0,
                "last_error",
                null
            )
        );
        increment(summary, "notified");
        return true;
    }

    private boolean notifyApproval(
        Map<String, Object> currentState,
        Map<String, Object> summary
    ) {
        var incidentId = String.valueOf(
            currentState.get("incident_id")
        );
        try {
            var incident = api.getIncident(incidentId);
            var status = stringValue(incident.get("status"));
            if ("CLOSED".equals(status)) {
                setState(incidentId, Map.of("stage", "done"));
                return true;
            }
            if (!"AWAITING_HUMAN".equals(status)) {
                if ("ESCALATED".equals(status)) {
                    var next = setState(
                        incidentId,
                        Map.of("stage", "notify_escalation")
                    );
                    return notifyEscalation(next, summary);
                }
                setState(
                    incidentId,
                    mapOf(
                        "stage",
                        "done",
                        "last_error",
                        "incident status changed to " + status
                    )
                );
                return true;
            }
            var approvals = api.getApprovals(incidentId);
            var approvalId = stringValue(
                currentState.get("approval_id")
            );
            Map<String, Object> approval = null;
            for (var item : approvals) {
                if (
                    approvalId.isEmpty()
                        && "pending".equals(item.get("decision"))
                ) {
                    approval = item;
                    break;
                }
                if (
                    !approvalId.isEmpty()
                        && approvalId.equals(
                            stringValue(item.get("approval_id"))
                        )
                        && "pending".equals(item.get("decision"))
                ) {
                    approval = item;
                    break;
                }
            }
            if (approval == null) {
                setState(incidentId, Map.of("stage", "done"));
                return true;
            }
            var diagnosis = incident.get("ai_diagnosis") instanceof Map<?, ?> map
                ? map.get("diagnosis")
                : null;
            if (feishuCardModeReady()) {
                var card = FeishuCardBuilder.buildApprovalCard(
                    incident,
                    approval,
                    settings.dashboardUrl()
                );
                var delivery = sendFeishuCard(card, null);
                bindFeishuThread(
                    incidentId,
                    delivery.chatId(),
                    delivery.messageId()
                );
            } else {
                var payload = NotificationTemplates.buildApprovalNotification(
                    incident,
                    approval,
                    new NotificationTemplates.ApprovalOptions(
                        settings.dashboardUrl(),
                        null,
                        notificationChannel(),
                        mapOf("diagnosis", diagnosis),
                        3600,
                        settings.notificationActionsEnabled()
                    )
                );
                notificationHub.send(payload);
            }
        } catch (RuntimeException exception) {
            var attempts = intValue(currentState.get("attempts")) + 1;
            setState(
                incidentId,
                mapOf(
                    "stage",
                    "notify_approval",
                    "attempts",
                    attempts,
                    "last_error",
                    errorSummary(
                        exception.getClass().getSimpleName()
                            + ": " + errorMessage(exception)
                    )
                )
            );
            addError(summary, incidentId, exception);
            return false;
        }
        setState(
            incidentId,
            mapOf(
                "stage",
                "done",
                "attempts",
                0,
                "last_error",
                null
            )
        );
        increment(summary, "notified");
        return true;
    }

    private void ensureAiAnalyzing(Map<String, Object> incident) {
        var incidentId = String.valueOf(incident.get("incident_id"));
        var status = stringValue(incident.get("status"));
        if ("RECEIVED".equals(status)) {
            transition(
                incidentId,
                "REMEDIATING",
                requestId("triage-start", incidentId),
                "auto-triage claimed incident"
            );
            status = "REMEDIATING";
        }
        if ("REMEDIATING".equals(status) || "VERIFYING".equals(status)) {
            transition(
                incidentId,
                "AI_ANALYZING",
                requestId("triage-analyze", incidentId),
                "dsh-pi auto-triage"
            );
            status = "AI_ANALYZING";
        }
        if (!"AI_ANALYZING".equals(status)) {
            throw new TriageApiError(
                "INVALID_STATE_TRANSITION",
                "auto-triage cannot analyze incident in status " + status
            );
        }
    }

    private void transition(
        String incidentId,
        String target,
        String requestId,
        String reason
    ) {
        api.transition(
            incidentId,
            target,
            requestId,
            reason.length() > 1000
                ? reason.substring(0, 1000)
                : reason,
            "system"
        );
    }

    private Map<String, Object> setState(
        String incidentId,
        Map<String, Object> fields
    ) {
        var record = state.get(incidentId);
        if (record == null) {
            record = new LinkedHashMap<>();
            record.put("incident_id", incidentId);
            record.put("stage", "diagnosing");
            record.put("action", null);
            record.put("target", null);
            record.put("params", null);
            record.put("approval_id", null);
            record.put("reason", null);
            record.put("attempts", 0);
            record.put("last_error", null);
        }
        record.putAll(fields);
        record.put("incident_id", incidentId);
        return state.put(record);
    }

    private boolean isRecent(
        Map<String, Object> incident,
        Instant now
    ) {
        var candidates = new ArrayList<Instant>();
        try {
            var created = parseInstant(incident.get("created_at"));
            if (created != null) {
                candidates.add(created);
            }
        } catch (RuntimeException ignored) {
            // Ignore malformed created_at.
        }
        if (incident.get("triage_guidance") instanceof Map<?, ?> guidance) {
            try {
                var requested = parseInstant(
                    guidance.get("requested_at")
                );
                if (requested != null) {
                    candidates.add(requested);
                }
            } catch (RuntimeException ignored) {
                // Ignore malformed requested_at.
            }
        }
        if (candidates.isEmpty()) {
            return false;
        }
        var latest = candidates.stream()
            .max(Instant::compareTo)
            .orElseThrow();
        return Duration.between(latest, now).getSeconds()
            <= settings.triageMaxAgeSeconds();
    }

    private boolean retryDue(
        Map<String, Object> currentState,
        Instant now
    ) {
        int attempts = intValue(currentState.get("attempts"));
        if (attempts <= 0) {
            return true;
        }
        Instant updated;
        try {
            updated = parseInstant(currentState.get("updated_at"));
        } catch (RuntimeException exception) {
            return true;
        }
        if (updated == null) {
            return true;
        }
        var due = updated.plusMillis(
            (long) Math.ceil(
                retryDelaySeconds(attempts) * 1000.0
            )
        );
        return !now.isBefore(due);
    }

    private double retryDelaySeconds(int attempts) {
        int exponent = Math.max(1, attempts) - 1;
        double delay = settings.triageQuotaRetryBaseSeconds()
            * Math.pow(2, exponent);
        return Math.min(
            delay,
            settings.triageQuotaRetryMaxSeconds()
        );
    }

    private record CardDelivery(String chatId, String messageId) {}

    private String feishuCardChatId() {
        var approvalChat = settings.feishuApprovalChatId();
        if (approvalChat != null && !approvalChat.strip().isEmpty()) {
            return approvalChat.strip();
        }
        for (var item : settings.feishuAllowedChatIds()) {
            if (item != null && !item.strip().isEmpty()) {
                return item.strip();
            }
        }
        return null;
    }

    private boolean feishuCardModeReady() {
        if (!settings.feishuApprovalCardsEnabled()) {
            return false;
        }
        if (feishuCardChatId() == null) {
            return false;
        }
        if (feishuCardSender != null) {
            return true;
        }
        return truthy(settings.feishuAppId())
            && truthy(settings.feishuAppSecret());
    }

    private CardDelivery sendFeishuCard(
        Map<String, Object> card,
        String explicitChatId
    ) {
        var chatId = explicitChatId != null
                && !explicitChatId.strip().isEmpty()
            ? explicitChatId.strip()
            : feishuCardChatId();
        if (chatId == null) {
            throw new NotificationError(
                "FEISHU_CARD_NOT_CONFIGURED",
                "Feishu approval card chat id is not configured",
                503
            );
        }
        String messageId;
        try {
            if (feishuCardSender != null) {
                messageId = feishuCardSender.sendCard(chatId, card);
            } else {
                if (
                    !truthy(settings.feishuAppId())
                        || !truthy(settings.feishuAppSecret())
                ) {
                    throw new NotificationError(
                        "FEISHU_CARD_NOT_CONFIGURED",
                        "Feishu app credentials are not configured for approval cards",
                        503
                    );
                }
                var client = new FeishuClient(
                    settings.feishuAppId(),
                    settings.feishuAppSecret(),
                    settings.feishuApiBaseUrl(),
                    FeishuClient.FEISHU_REPLY_TIMEOUT_SECONDS,
                    new JdkApprovalHttpTransport()
                );
                try {
                    messageId = client.sendCard(chatId, card);
                } finally {
                    client.close();
                }
            }
        } catch (NotificationError exception) {
            throw exception;
        } catch (RuntimeException exception) {
            throw new NotificationError(
                "FEISHU_CARD_FAILED",
                Redactor.redactText(
                    exception.getMessage() == null
                        ? exception.getClass().getSimpleName()
                        : exception.getMessage(),
                    300
                ),
                502
            );
        }
        return new CardDelivery(
            chatId,
            messageId == null || messageId.isEmpty()
                ? null
                : messageId
        );
    }

    private void bindFeishuThread(
        String incidentId,
        String chatId,
        String messageId
    ) {
        if (
            incidentId == null
                || incidentId.isEmpty()
                || messageId == null
                || messageId.isEmpty()
        ) {
            return;
        }
        try {
            api.bindFeishuThread(incidentId, chatId, messageId);
        } catch (RuntimeException ignored) {
            // Binding must not resend an already delivered card.
        }
    }

    private static String confirmedRecoveryOutcome(
        Map<String, Object> incident
    ) {
        if (!"CLOSED".equals(stringValue(incident.get("status")))) {
            return null;
        }
        if (
            !(incident.get("resolution") instanceof Map<?, ?> resolution)
                || Boolean.TRUE.equals(resolution.get("manual_close"))
        ) {
            return null;
        }
        if (
            !(resolution.get("health_check") instanceof Map<?, ?> health)
                || !Boolean.TRUE.equals(health.get("success"))
        ) {
            return null;
        }
        var result = health.get("result") instanceof Map<?, ?> map
            ? map
            : Map.of();
        if (
            Boolean.TRUE.equals(result.get("healthy"))
                && !"action_wrapper".equals(
                    stringValue(result.get("source"))
                )
        ) {
            return "recovered";
        }
        return "action_completed";
    }

    private Map<String, Object> recoveryContext(
        Map<String, Object> incident,
        String action,
        Object target,
        String outcome
    ) {
        var alert = incident.get("alert") instanceof Map<?, ?> map
            ? map
            : Map.of();
        var diagnosis = incident.get("ai_diagnosis") instanceof Map<?, ?> map
            ? map
            : Map.of();
        var alertSnapshot = new LinkedHashMap<String, Object>();
        alertSnapshot.put(
            "alert_name",
            alert.get("alert_name")
        );
        alertSnapshot.put(
            "alertname",
            alert.get("alertname")
        );
        alertSnapshot.put("kind", alert.get("kind"));
        var diagnosisSnapshot = new LinkedHashMap<String, Object>();
        diagnosisSnapshot.put(
            "diagnosis",
            diagnosis.get("diagnosis")
        );
        diagnosisSnapshot.put(
            "recommendation",
            diagnosis.get("recommendation")
        );
        diagnosisSnapshot.put(
            "proposed_action",
            diagnosis.get("proposed_action")
        );
        diagnosisSnapshot.put(
            "risk_level",
            diagnosis.get("risk_level")
        );
        var snapshot = new LinkedHashMap<String, Object>();
        snapshot.put("incident_id", incident.get("incident_id"));
        snapshot.put("machine_id", incident.get("machine_id"));
        snapshot.put(
            "target",
            truthy(incident.get("target"))
                ? incident.get("target")
                : target
        );
        snapshot.put("severity", incident.get("severity"));
        snapshot.put("service", incident.get("service"));
        snapshot.put("alert", alertSnapshot);
        snapshot.put("ai_diagnosis", diagnosisSnapshot);
        var redacted = Redactor.redactData(snapshot);
        var context = new LinkedHashMap<String, Object>();
        context.put("incident", redacted);
        context.put("action", action);
        context.put("target", target);
        context.put("outcome", outcome);
        context.put("recovered", "recovered".equals(outcome));
        return context;
    }

    private void queueRecoveryFeedback(
        String incidentId,
        String jobId,
        String action,
        Object target,
        Map<String, Object> summary
    ) {
        if (incidentId == null || incidentId.isEmpty()) {
            return;
        }
        var existing = state.getRecoveryFeedback(incidentId);
        if (
            existing != null
                && Set.of("pending", "sent").contains(
                    stringValue(existing.get("status"))
                )
        ) {
            return;
        }
        Map<String, Object> incident;
        try {
            incident = api.getIncident(incidentId);
        } catch (TriageApiError exception) {
            state.putRecoveryFeedback(
                mapOf(
                    "incident_id",
                    incidentId,
                    "job_id",
                    jobId,
                    "action",
                    action,
                    "target",
                    target,
                    "context",
                    null,
                    "status",
                    "pending",
                    "attempts",
                    1,
                    "last_error",
                    errorSummary(
                        exception.getClass().getSimpleName()
                            + ": " + errorMessage(exception)
                    )
                )
            );
            return;
        }
        if (
            !incidentId.equals(
                stringValue(incident.get("incident_id"))
            )
        ) {
            return;
        }
        var outcome = confirmedRecoveryOutcome(incident);
        if (outcome == null) {
            return;
        }
        state.putRecoveryFeedback(
            mapOf(
                "incident_id",
                incidentId,
                "job_id",
                jobId,
                "action",
                action,
                "target",
                target,
                "context",
                recoveryContext(
                    incident,
                    action,
                    target,
                    outcome
                ),
                "status",
                "pending",
                "attempts",
                0,
                "last_error",
                null
            )
        );
    }

    private void sendRecoveryFeedback(
        Map<String, Object> context
    ) {
        var incident = context.get("incident") instanceof Map<?, ?> map
            ? toStringMap(map)
            : Map.<String, Object>of();
        var action = stringValue(context.get("action"));
        var target = context.get("target");
        var recovered = "recovered".equals(
            stringValue(context.get("outcome"))
        );
        if (feishuCardModeReady()) {
            var card = FeishuCardBuilder.buildRecoveryFeedbackCard(
                incident,
                action,
                recovered,
                settings.dashboardUrl(),
                target
            );
            sendFeishuCard(card, null);
        } else {
            var payload = NotificationTemplates.buildRecoveryFeedbackNotification(
                incident,
                action,
                recovered,
                settings.dashboardUrl(),
                target,
                notificationChannel()
            );
            notificationHub.send(payload);
        }
    }

    private void processRecoveryFeedback(
        Map<String, Object> summary
    ) {
        for (var row : state.pendingRecoveryFeedback()) {
            var incidentId = String.valueOf(
                row.get("incident_id")
            );
            var contextValue = row.get("context");
            var current = new LinkedHashMap<String, Object>(row);
            Map<String, Object> context = null;
            try {
                if (contextValue instanceof Map<?, ?> map) {
                    context = toStringMap(map);
                } else {
                    var incident = api.getIncident(incidentId);
                    if (
                        !incidentId.equals(
                            stringValue(incident.get("incident_id"))
                        )
                    ) {
                        state.deleteRecoveryFeedback(incidentId);
                        continue;
                    }
                    var outcome = confirmedRecoveryOutcome(incident);
                    if (outcome == null) {
                        state.deleteRecoveryFeedback(incidentId);
                        continue;
                    }
                    context = recoveryContext(
                        incident,
                        stringValue(row.get("action")),
                        row.get("target"),
                        outcome
                    );
                    var updated = new LinkedHashMap<>(current);
                    updated.put("context", context);
                    current = new LinkedHashMap<>(
                        state.putRecoveryFeedback(updated)
                    );
                }
                sendRecoveryFeedback(context);
            } catch (RuntimeException exception) {
                var attempts = intValue(current.get("attempts")) + 1;
                var failed = new LinkedHashMap<>(current);
                failed.put("context", context);
                failed.put("status", "pending");
                failed.put("attempts", attempts);
                failed.put(
                    "last_error",
                    errorSummary(
                        exception.getClass().getSimpleName()
                            + ": " + errorMessage(exception)
                    )
                );
                state.putRecoveryFeedback(failed);
                addError(summary, incidentId, exception);
                continue;
            }
            var sent = new LinkedHashMap<>(current);
            sent.put("context", context);
            sent.put("status", "sent");
            sent.put("attempts", intValue(current.get("attempts")));
            sent.put("last_error", null);
            state.putRecoveryFeedback(sent);
            increment(summary, "notified");
        }
    }

    private String notificationChannel() {
        var triage = settings.triageNotificationChannel();
        if (triage != null && !triage.isEmpty()) {
            return triage;
        }
        var channel = settings.notificationChannel();
        return channel == null || channel.isEmpty() ? null : channel;
    }

    private String errorSummary(String message) {
        var text = Redactor.redactText(message, 500);
        var token = settings.apiToken();
        if (token != null && !token.isEmpty()) {
            text = text.replace(token, "[REDACTED]");
        }
        return text;
    }

    private void addError(
        Map<String, Object> summary,
        String incidentId,
        Throwable exception
    ) {
        var entry = new LinkedHashMap<String, Object>();
        entry.put("incident_id", incidentId);
        entry.put(
            "error",
            errorSummary(
                exception.getClass().getSimpleName()
                    + ": " + errorMessage(exception)
            )
        );
        @SuppressWarnings("unchecked")
        var errors = (List<Map<String, Object>>) summary.get(
            "errors"
        );
        errors.add(entry);
    }

    private static void increment(
        Map<String, Object> summary,
        String key
    ) {
        summary.put(key, intValue(summary.get(key)) + 1);
    }

    private static String errorCode(Throwable exception) {
        if (exception instanceof OpenClawError error) {
            return error.code();
        }
        if (exception instanceof ApiError error) {
            return error.code().name();
        }
        return null;
    }

    private static String errorMessage(Throwable exception) {
        return exception == null || exception.getMessage() == null
            ? ""
            : exception.getMessage();
    }

    private static String requestId(
        String prefix,
        String incidentId
    ) {
        return prefix + "-" + incidentId + "-"
            + UUID.randomUUID().toString().replace("-", "")
                .substring(0, 12);
    }

    private static Instant parseInstant(Object value) {
        if (!(value instanceof String text) || text.isEmpty()) {
            return null;
        }
        return Timestamps.parseDatetime(text);
    }

    private static int intValue(Object value) {
        if (value instanceof Number number) {
            return number.intValue();
        }
        if (value instanceof String text && !text.isEmpty()) {
            try {
                return Integer.parseInt(text);
            } catch (NumberFormatException ignored) {
                return 0;
            }
        }
        return 0;
    }

    private static String stringValue(Object value) {
        return value == null ? "" : String.valueOf(value);
    }

    private static String stringOrNull(Object value) {
        return value == null ? null : String.valueOf(value);
    }

    private static boolean truthy(Object value) {
        if (value == null) {
            return false;
        }
        if (value instanceof String text) {
            return !text.isEmpty();
        }
        if (value instanceof Boolean flag) {
            return flag;
        }
        if (value instanceof Number number) {
            return number.doubleValue() != 0.0;
        }
        return true;
    }

    private static String firstTruthyString(Object... values) {
        for (var value : values) {
            if (truthy(value)) {
                return String.valueOf(value);
            }
        }
        return null;
    }

    private static Map<String, Object> mapOf(Object... pairs) {
        var map = new LinkedHashMap<String, Object>();
        for (int index = 0; index < pairs.length; index += 2) {
            map.put(String.valueOf(pairs[index]), pairs[index + 1]);
        }
        return map;
    }

    private static Map<String, Object> toStringMap(Map<?, ?> map) {
        var result = new LinkedHashMap<String, Object>();
        map.forEach((key, value) ->
            result.put(String.valueOf(key), value)
        );
        return result;
    }
}
