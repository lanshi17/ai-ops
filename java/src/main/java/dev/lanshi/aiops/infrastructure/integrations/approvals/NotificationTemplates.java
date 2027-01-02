package dev.lanshi.aiops.infrastructure.integrations.approvals;

import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import dev.lanshi.aiops.infrastructure.security.Redactor;
import java.nio.charset.StandardCharsets;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import tools.jackson.databind.json.JsonMapper;

/**
 * Builds redacted notification-hub payloads for approval and incident events.
 * Field names and content limits mirror the Python notification adapter.
 */
public final class NotificationTemplates {

    public static final int MAX_CONTENT = 4800;
    public static final int MAX_METADATA_BYTES = 4000;
    private static final String TRUNCATED_SUFFIX = "\n...[TRUNCATED]";
    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );

    private NotificationTemplates() {}

    public record ApprovalOptions(
        String dashboardUrl,
        String callbackUrl,
        String channel,
        Object remediationResult,
        int actionTtlSeconds,
        boolean includeActions
    ) {

        public ApprovalOptions {
            Objects.requireNonNull(dashboardUrl, "dashboardUrl");
        }

        public static ApprovalOptions defaults(String dashboardUrl) {
            return new ApprovalOptions(
                dashboardUrl,
                null,
                null,
                null,
                3600,
                true
            );
        }
    }

    public record EscalationOptions(
        String dashboardUrl,
        String channel,
        Map<String, ?> diagnosis,
        String action
    ) {

        public EscalationOptions {
            Objects.requireNonNull(dashboardUrl, "dashboardUrl");
        }
    }

    public static Map<String, Object> buildApprovalNotification(
        Map<String, ?> incident,
        Map<String, ?> approval,
        ApprovalOptions options
    ) {
        Objects.requireNonNull(incident, "incident");
        Objects.requireNonNull(approval, "approval");
        Objects.requireNonNull(options, "options");
        var incidentId = shortText(incident.get("incident_id"), 64, "-");
        var alert = asMap(incident.get("alert"));
        var trigger = alert.get("trigger");
        var alertName = shortText(
            firstTruthy(
                alert.get("alert_name"),
                alert.get("alertname"),
                trigger instanceof Map<?, ?> ? trigger : null,
                incident.get("service")
            ),
            120,
            "-"
        );
        var target = shortText(incident.get("target"), 160, "-");
        var hasMachine = isTruthy(incident.get("machine_id"));
        var machineId = hasMachine
            ? shortText(incident.get("machine_id"), 64, "-")
            : null;
        var severity = shortText(incident.get("severity"), 32, "-");
        var diagnosis = asMap(incident.get("ai_diagnosis"));
        var aiSummary = shortText(
            firstTruthy(
                diagnosis.get("diagnosis"),
                diagnosis.get("recommendation"),
                "N/A"
            ),
            600,
            "-"
        );
        var recommendation = shortText(
            firstTruthy(diagnosis.get("recommendation"), "N/A"),
            400,
            "-"
        );
        var action = shortText(
            firstTruthy(
                approval.get("approved_action"),
                diagnosis.get("proposed_action"),
                "N/A"
            ),
            128,
            "-"
        );
        var rawHash = firstTruthy(
            approval.get("approved_params_hash"),
            diagnosis.get("approved_params_hash")
        );
        var paramsHash = rawHash == null
            ? "sha256:pending"
            : truncate(String.valueOf(rawHash), 80);
        var risk = shortText(
            firstTruthy(
                diagnosis.get("risk_level"),
                incident.get("risk_level"),
                "unknown"
            ),
            32,
            "-"
        );
        var expiresAt = shortText(approval.get("expires_at"), 40, "-");
        var remediation = options.remediationResult() == null
            ? "see incident timeline"
            : options.remediationResult();
        var fixSummary = shortText(remediation, 500, "-");
        var link = DashboardLinks.incidentUrl(
            options.dashboardUrl(),
            incidentId
        );
        var title = truncate(
            "[AIOps 审批] " + severity + " " + alertName + " · " + incidentId,
            200
        );
        var lines = new StringBuilder();
        appendLine(lines, "Incident: " + incidentId);
        appendLine(lines, "告警: " + alertName);
        appendLine(lines, "目标: " + target);
        if (machineId != null) {
            appendLine(lines, "机器: " + machineId);
        }
        appendLine(lines, "等级: " + severity);
        appendLine(lines, "确定性修复结果: " + fixSummary);
        appendLine(lines, "AI 诊断摘要: " + aiSummary);
        appendLine(lines, "推荐操作: " + recommendation);
        appendLine(lines, "待审批动作: " + action);
        appendLine(lines, "参数摘要: " + paramsHash);
        appendLine(lines, "风险等级: " + risk);
        appendLine(lines, "审批过期时间: " + expiresAt);
        appendLine(lines, "处理链接: " + link);
        appendLine(lines, "");
        appendLine(
            lines,
            "在事件详情页可直接查看最新诊断并批准或拒绝待审批动作；"
                + "也可以发送提示词让 Agent 继续排查。发送提示词会替代当前待审批方案"
                + "（旧方案标记为 superseded），且发送提示词不代表批准任何方案，"
                + "新的分析结果仍需按原策略和审批流程确认。"
        );
        appendLine(
            lines,
            "操作链接仅表示可确认或取消该待审批能力，不代表已批准；"
                + "Incident API 会校验签名、过期时间、动作和参数摘要。"
        );
        var content = truncateContent(lines.toString());
        var rawMetadata = new LinkedHashMap<String, Object>();
        rawMetadata.put("incident_id", incidentId);
        rawMetadata.put("approval_id", approval.get("approval_id"));
        rawMetadata.put("approved_action", approval.get("approved_action"));
        rawMetadata.put(
            "approved_params_hash",
            approval.get("approved_params_hash")
        );
        rawMetadata.put("risk_level", risk);
        rawMetadata.put("severity", severity);
        rawMetadata.put("service", incident.get("service"));
        rawMetadata.put("target", incident.get("target"));
        rawMetadata.put("machine_id", incident.get("machine_id"));
        var metadata = redactedMap(rawMetadata);
        while (
            CODEC.write(metadata).getBytes(StandardCharsets.UTF_8).length
                > MAX_METADATA_BYTES
                && (metadata.containsKey("target")
                    || metadata.containsKey("service"))
        ) {
            metadata.remove("target");
            metadata.remove("service");
        }
        var ttl = Math.max(
            60,
            Math.min(Math.max(1, options.actionTtlSeconds()), 604800)
        );
        var payload = new LinkedHashMap<String, Object>();
        payload.put("title", title);
        payload.put("content", content);
        payload.put("level", severityLevel(severity));
        payload.put("type", "markdown");
        payload.put("tags", List.of("aiops", "approval", truncate(severity, 40)));
        payload.put("metadata", metadata);
        putChannel(payload, options.channel());
        if (options.includeActions()) {
            payload.put("actions", true);
            payload.put("action_ttl_seconds", ttl);
            if (isTruthy(options.callbackUrl())) {
                payload.put("callback_url", String.valueOf(options.callbackUrl()));
            }
        }
        return payload;
    }

    public static Map<String, Object> buildTriageEscalationNotification(
        Map<String, ?> incident,
        String reason,
        EscalationOptions options
    ) {
        Objects.requireNonNull(incident, "incident");
        Objects.requireNonNull(options, "options");
        var incidentId = shortText(incident.get("incident_id"), 64, "-");
        var alert = asMap(incident.get("alert"));
        var alertName = shortText(
            firstTruthy(
                alert.get("alert_name"),
                alert.get("alertname"),
                alert.get("kind"),
                incident.get("service")
            ),
            120,
            "-"
        );
        var severity = shortText(incident.get("severity"), 32, "-");
        var diagnosis = options.diagnosis() == null
            ? Map.<String, Object>of()
            : options.diagnosis();
        var summary = shortText(diagnosis.get("diagnosis"), 800, "暂无");
        var recommendation = shortText(
            diagnosis.get("recommendation"),
            600,
            "暂无"
        );
        var proposed = shortText(
            firstTruthy(
                options.action(),
                diagnosis.get("proposed_action"),
                "N/A"
            ),
            128,
            "-"
        );
        var risk = shortText(
            firstTruthy(diagnosis.get("risk_level"), "unknown"),
            32,
            "-"
        );
        var link = DashboardLinks.incidentUrl(
            options.dashboardUrl(),
            incidentId
        );
        var lines = new StringBuilder();
        appendLine(lines, "Incident: " + incidentId);
        appendLine(lines, "告警: " + alertName);
        appendLine(
            lines,
            "目标/机器: " + shortText(incident.get("target"), 160, "-")
                + " / "
                + shortText(incident.get("machine_id"), 64, "-")
        );
        appendLine(
            lines,
            "等级/状态: " + severity
                + " / "
                + shortText(incident.get("status"), 32, "-")
        );
        appendLine(lines, "dsh-pi 诊断: " + summary);
        appendLine(lines, "建议: " + recommendation);
        appendLine(lines, "建议动作: " + proposed + " · 风险: " + risk);
        appendLine(lines, "人工介入原因: " + shortText(reason, 1000, "-"));
        appendLine(lines, "处理链接: " + link);
        appendLine(lines, "");
        appendLine(
            lines,
            "打开同一事件详情可查看最新诊断、批准或拒绝待审批方案，"
                + "也可以发送提示词让 Agent 继续排查（发送提示词会替代当前待审批方案，"
                + "不代表批准任何方案）。"
        );
        var rawMetadata = new LinkedHashMap<String, Object>();
        rawMetadata.put("incident_id", incidentId);
        rawMetadata.put("machine_id", incident.get("machine_id"));
        rawMetadata.put("service", incident.get("service"));
        rawMetadata.put("target", incident.get("target"));
        rawMetadata.put("severity", severity);
        rawMetadata.put("proposed_action", proposed);
        rawMetadata.put("reason", shortText(reason, 300, "-"));
        var payload = new LinkedHashMap<String, Object>();
        payload.put(
            "title",
            truncate(
                "[AIOps 人工介入] " + severity + " " + alertName + " · "
                    + incidentId,
                200
            )
        );
        payload.put(
            "content",
            Redactor.redactText(truncateContent(lines.toString()), MAX_CONTENT)
        );
        payload.put("level", severityLevel(severity));
        payload.put("type", "markdown");
        payload.put(
            "tags",
            List.of(
                "aiops",
                "auto-triage",
                "human-intervention",
                truncate(severity, 40)
            )
        );
        payload.put("metadata", redactedMap(rawMetadata));
        putChannel(payload, options.channel());
        return payload;
    }

    public static Map<String, Object> buildRecoveryFeedbackNotification(
        Map<String, ?> incident,
        String action,
        boolean recovered,
        String dashboardUrl
    ) {
        return buildRecoveryFeedbackNotification(
            incident,
            action,
            recovered,
            dashboardUrl,
            null,
            null
        );
    }

    public static Map<String, Object> buildRecoveryFeedbackNotification(
        Map<String, ?> incident,
        String action,
        boolean recovered,
        String dashboardUrl,
        Object target,
        String channel
    ) {
        Objects.requireNonNull(incident, "incident");
        var incidentId = shortText(incident.get("incident_id"), 64, "-");
        var alert = asMap(incident.get("alert"));
        var alertName = shortText(
            firstTruthy(
                alert.get("alert_name"),
                alert.get("alertname"),
                incident.get("service")
            ),
            120,
            "-"
        );
        var severity = shortText(incident.get("severity"), 32, "-");
        var machine = shortText(
            firstTruthy(
                incident.get("machine_id"),
                target,
                incident.get("target")
            ),
            160,
            "-"
        );
        var actionName = shortText(action, 128, "-");
        var diagnosisSummary = recoveryDiagnosisSummary(incident);
        var outcome = recoveryOutcomeText(recovered);
        var link = DashboardLinks.incidentUrl(dashboardUrl, incidentId);
        var lines = new StringBuilder();
        appendLine(lines, "Incident: " + incidentId);
        appendLine(lines, "机器: " + machine);
        appendLine(lines, "动作: " + actionName);
        appendLine(lines, "处置结果: " + outcome);
        appendLine(lines, "AI 诊断摘要: " + diagnosisSummary);
        appendLine(lines, "处理链接: " + link);
        var rawMetadata = new LinkedHashMap<String, Object>();
        rawMetadata.put("incident_id", incidentId);
        rawMetadata.put("machine_id", incident.get("machine_id"));
        rawMetadata.put(
            "target",
            firstTruthy(incident.get("target"), target)
        );
        rawMetadata.put("action", actionName);
        rawMetadata.put(
            "outcome",
            recovered ? "recovered" : "action_completed"
        );
        rawMetadata.put("service", incident.get("service"));
        rawMetadata.put("severity", severity);
        var payload = new LinkedHashMap<String, Object>();
        payload.put(
            "title",
            truncate(
                "[AIOps 处置结果] " + severity + " " + alertName + " · "
                    + incidentId,
                200
            )
        );
        payload.put(
            "content",
            Redactor.redactText(truncateContent(lines.toString()), MAX_CONTENT)
        );
        payload.put("level", severityLevel(severity));
        payload.put("type", "markdown");
        payload.put(
            "tags",
            List.of(
                "aiops",
                "auto-triage",
                "recovery-feedback",
                recovered ? "recovered" : "action-completed",
                truncate(severity, 40)
            )
        );
        payload.put("metadata", redactedMap(rawMetadata));
        putChannel(payload, channel);
        return payload;
    }

    public static Map<String, Object> buildDiagnosisNotification(
        Map<String, ?> incident,
        Map<String, ?> output,
        String dashboardUrl,
        String channel
    ) {
        Objects.requireNonNull(incident, "incident");
        Objects.requireNonNull(output, "output");
        var incidentId = stringOrEmpty(
            firstTruthy(incident.get("incident_id"), output.get("incident_id"))
        );
        var severity = stringOrEmpty(incident.get("severity"));
        var alert = asMap(incident.get("alert"));
        var alertName = stringOrEmpty(
            firstTruthy(
                alert.get("alert_name"),
                alert.get("alertname"),
                "Incident"
            )
        );
        var lowered = severity.toLowerCase(Locale.ROOT);
        var level = lowered.equals("high") || lowered.equals("critical")
            ? "error"
            : lowered.equals("medium") ? "warning" : "info";
        var link = DashboardLinks.incidentUrl(dashboardUrl, incidentId);
        var lines = new StringBuilder();
        appendLine(lines, "Incident: " + incidentId);
        appendLine(lines, "告警: " + alertName);
        appendLine(
            lines,
            "机器/目标: " + stringOrDash(incident.get("machine_id"))
                + " / "
                + stringOrDash(incident.get("target"))
        );
        appendLine(lines, "诊断: " + stringOrEmpty(output.get("diagnosis")));
        appendLine(
            lines,
            "建议: " + stringOrEmpty(output.get("recommendation"))
        );
        appendLine(
            lines,
            "待审批动作: " + stringOrEmpty(output.get("proposed_action"))
        );
        appendLine(
            lines,
            "风险等级: " + stringOrEmpty(output.get("risk_level"))
                + " · 人工审批: "
                + stringOrEmpty(output.get("require_human"))
        );
        appendLine(lines, "置信度: " + stringOrEmpty(output.get("confidence")));
        appendLine(lines, "处理链接: " + link);
        var rawMetadata = new LinkedHashMap<String, Object>();
        rawMetadata.put("incident_id", incidentId);
        rawMetadata.put("machine_id", incident.get("machine_id"));
        rawMetadata.put("proposed_action", output.get("proposed_action"));
        rawMetadata.put("risk_level", output.get("risk_level"));
        rawMetadata.put("require_human", output.get("require_human"));
        rawMetadata.put("confidence", output.get("confidence"));
        var payload = new LinkedHashMap<String, Object>();
        payload.put(
            "title",
            truncate(
                "[AIOps 诊断] " + (severity.isEmpty() ? "info" : severity)
                    + " " + alertName + " · " + incidentId,
                200
            )
        );
        payload.put(
            "content",
            Redactor.redactText(lines.toString(), MAX_CONTENT)
        );
        payload.put("level", level);
        payload.put("type", "markdown");
        payload.put(
            "tags",
            List.of(
                "aiops",
                "ai-diagnosis",
                truncate(severity.isEmpty() ? "info" : severity, 40)
            )
        );
        payload.put("metadata", redactedMap(rawMetadata));
        putChannel(payload, channel);
        return payload;
    }

    static String recoveryOutcomeText(boolean recovered) {
        return recovered
            ? "健康检查已确认恢复（healthy=true，自动关闭）"
            : "动作执行成功，未独立确认恢复（缺少独立健康检查证据）";
    }

    static String recoveryDiagnosisSummary(Map<String, ?> incident) {
        var diagnosis = asMap(incident.get("ai_diagnosis"));
        return shortText(
            firstTruthy(
                diagnosis.get("diagnosis"),
                diagnosis.get("recommendation"),
                "暂无"
            ),
            600,
            "暂无"
        );
    }

    static String severityLevel(String severity) {
        var value = severity == null
            ? ""
            : severity.toLowerCase(Locale.ROOT);
        if (value.equals("critical") || value.equals("high") || value.equals("error")) {
            return "error";
        }
        if (value.equals("medium") || value.equals("warning")) {
            return "warning";
        }
        if (value.equals("low") || value.equals("info")) {
            return "info";
        }
        return "warning";
    }

    static String shortText(Object value, int limit, String fallback) {
        if (value == null || "".equals(value)) {
            return fallback;
        }
        String text;
        if (value instanceof String string) {
            text = string;
        } else {
            try {
                text = CODEC.write(Redactor.redactData(value));
            } catch (RuntimeException exception) {
                text = String.valueOf(value);
            }
        }
        var redacted = Redactor.redactText(text, limit);
        return redacted.isEmpty() ? fallback : redacted;
    }

    static Map<String, Object> asMap(Object value) {
        if (!(value instanceof Map<?, ?> map)) {
            return Map.of();
        }
        var result = new LinkedHashMap<String, Object>();
        map.forEach((key, item) -> result.put(String.valueOf(key), item));
        return result;
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> redactedMap(Map<String, Object> value) {
        return (Map<String, Object>) Redactor.redactData(value);
    }

    public static Object firstTruthy(Object... values) {
        for (var value : values) {
            if (isTruthy(value)) {
                return value;
            }
        }
        return null;
    }

    public static boolean isTruthy(Object value) {
        if (value == null) {
            return false;
        }
        if (value instanceof CharSequence text) {
            return !text.isEmpty();
        }
        if (value instanceof Boolean flag) {
            return flag;
        }
        if (value instanceof Number number) {
            return number.doubleValue() != 0.0;
        }
        if (value instanceof Collection<?> items) {
            return !items.isEmpty();
        }
        if (value instanceof Map<?, ?> map) {
            return !map.isEmpty();
        }
        return true;
    }

    static String stringOrEmpty(Object value) {
        return value == null ? "" : String.valueOf(value);
    }

    static String stringOrDash(Object value) {
        return value == null ? "-" : String.valueOf(value);
    }

    public static String truncate(String value, int maxLength) {
        if (value == null || maxLength <= 0) {
            return "";
        }
        int codePoints = value.codePointCount(0, value.length());
        if (codePoints <= maxLength) {
            return value;
        }
        return value.substring(
            0,
            value.offsetByCodePoints(0, maxLength)
        );
    }

    private static String truncateContent(String content) {
        if (content.codePointCount(0, content.length()) <= MAX_CONTENT) {
            return content;
        }
        return truncate(content, MAX_CONTENT - 15) + TRUNCATED_SUFFIX;
    }

    private static void putChannel(
        Map<String, Object> payload,
        String channel
    ) {
        if (isTruthy(channel)) {
            payload.put("channel", truncate(String.valueOf(channel), 100));
        }
    }

    private static void appendLine(StringBuilder lines, String line) {
        if (!lines.isEmpty()) {
            lines.append('\n');
        }
        lines.append(line);
    }
}
