package dev.lanshi.aiops.infrastructure.integrations.approvals;

import dev.lanshi.aiops.infrastructure.security.Redactor;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Builds Feishu interactive cards for approval, recovery and triage events.
 */
public final class FeishuCardBuilder {

    private FeishuCardBuilder() {}

    public static Map<String, Object> buildApprovalCard(
        Map<String, ?> incident,
        Map<String, ?> approval,
        String dashboardUrl
    ) {
        var incidentId = NotificationTemplates.stringOrEmpty(
            incident.get("incident_id")
        );
        var approvalId = NotificationTemplates.stringOrEmpty(
            approval.get("approval_id")
        );
        var actionName = NotificationTemplates.stringOrEmpty(
            approval.get("approved_action")
        );
        var paramsHash = NotificationTemplates.stringOrEmpty(
            approval.get("approved_params_hash")
        );
        var alert = NotificationTemplates.asMap(incident.get("alert"));
        var alertName = NotificationTemplates.stringOrEmpty(
            NotificationTemplates.firstTruthy(
                alert.get("alert_name"),
                alert.get("alertname"),
                "Incident"
            )
        );
        var diagnosis = NotificationTemplates.asMap(
            incident.get("ai_diagnosis")
        );
        var summary = Redactor.redactText(
            NotificationTemplates.stringOrEmpty(
                NotificationTemplates.firstTruthy(
                    diagnosis.get("diagnosis"),
                    diagnosis.get("recommendation"),
                    "N/A"
                )
            ),
            400
        );
        var link = DashboardLinks.incidentUrl(dashboardUrl, incidentId);
        var content = String.join(
            "\n",
            "**Incident**: " + incidentId,
            "**告警**: "
                + Redactor.redactText(alertName, 120),
            "**目标**: "
                + NotificationTemplates.stringOrDash(
                    NotificationTemplates.firstTruthy(
                        incident.get("machine_id"),
                        incident.get("target")
                    )
                ),
            "**等级**: "
                + NotificationTemplates.stringOrDash(
                    incident.get("severity")
                ),
            "**待审批动作**: `"
                + Redactor.redactText(actionName, 128)
                + "`",
            "**参数摘要**: `"
                + NotificationTemplates.truncate(paramsHash, 80)
                + "`",
            "**AI 诊断摘要**: " + summary,
            "**审批过期时间**: "
                + NotificationTemplates.stringOrDash(
                    approval.get("expires_at")
                ),
            "**继续追问（可复制）**: @机器人 " + incidentId + " <提示词>，"
                + "或直接回复本话题 @机器人 <提示词>",
            "发送提示词会让 dsh-pi 重新分析并替代当前待审批方案，不代表批准。"
        );
        var baseValue = new LinkedHashMap<String, Object>();
        baseValue.put("kind", "approval_card");
        baseValue.put("incident_id", incidentId);
        baseValue.put("approval_id", approvalId);
        baseValue.put("approved_action", actionName);
        baseValue.put("approved_params_hash", paramsHash);
        var approve = new LinkedHashMap<String, Object>(baseValue);
        approve.put("decision", "approve");
        var reject = new LinkedHashMap<String, Object>(baseValue);
        reject.put("decision", "reject");
        var buttons = List.of(
            button("批准", "primary", approve),
            button("拒绝", "danger", reject),
            openDashboardButton(link)
        );
        return card(
            "AIOps 审批 · " + incidentId,
            "orange",
            content,
            buttons
        );
    }

    public static Map<String, Object> buildRecoveryFeedbackCard(
        Map<String, ?> incident,
        String action,
        boolean recovered,
        String dashboardUrl,
        Object target
    ) {
        var incidentId = NotificationTemplates.shortText(
            incident.get("incident_id"),
            64,
            "-"
        );
        var machine = NotificationTemplates.shortText(
            NotificationTemplates.firstTruthy(
                incident.get("machine_id"),
                target,
                incident.get("target")
            ),
            160,
            "-"
        );
        var actionName = NotificationTemplates.shortText(action, 128, "-");
        var diagnosisSummary =
            NotificationTemplates.recoveryDiagnosisSummary(incident);
        var outcome = NotificationTemplates.recoveryOutcomeText(recovered);
        var link = DashboardLinks.incidentUrl(dashboardUrl, incidentId);
        var content = String.join(
            "\n",
            "**Incident**: " + incidentId,
            "**机器**: " + machine,
            "**动作**: `" + actionName + "`",
            "**处置结果**: " + outcome,
            "**AI 诊断摘要**: " + diagnosisSummary,
            "**处理链接**: " + link
        );
        return card(
            "AIOps 处置结果 · " + incidentId,
            recovered ? "green" : "orange",
            Redactor.redactText(content, NotificationTemplates.MAX_CONTENT),
            null
        );
    }

    public static Map<String, Object> buildRecoveryFeedbackCard(
        Map<String, ?> incident,
        String action,
        boolean recovered,
        String dashboardUrl
    ) {
        return buildRecoveryFeedbackCard(
            incident,
            action,
            recovered,
            dashboardUrl,
            null
        );
    }

    public static Map<String, Object> buildTriageDiagnosticCard(
        Map<String, ?> incident,
        String reason,
        String dashboardUrl,
        Map<String, ?> diagnosis,
        String action
    ) {
        var incidentId = NotificationTemplates.shortText(
            incident.get("incident_id"),
            64,
            "-"
        );
        var alert = NotificationTemplates.asMap(incident.get("alert"));
        var alertName = NotificationTemplates.shortText(
            NotificationTemplates.firstTruthy(
                alert.get("alert_name"),
                alert.get("alertname"),
                alert.get("kind"),
                incident.get("service")
            ),
            120,
            "-"
        );
        var severity = NotificationTemplates.shortText(
            incident.get("severity"),
            32,
            "-"
        );
        var diagnosisMap = diagnosis == null
            ? Map.<String, Object>of()
            : diagnosis;
        var summary = NotificationTemplates.shortText(
            diagnosisMap.get("diagnosis"),
            800,
            "暂无"
        );
        var recommendation = NotificationTemplates.shortText(
            diagnosisMap.get("recommendation"),
            600,
            "暂无"
        );
        var proposed = NotificationTemplates.shortText(
            NotificationTemplates.firstTruthy(
                action,
                diagnosisMap.get("proposed_action"),
                "N/A"
            ),
            128,
            "-"
        );
        var risk = NotificationTemplates.shortText(
            NotificationTemplates.firstTruthy(
                diagnosisMap.get("risk_level"),
                "unknown"
            ),
            32,
            "-"
        );
        var link = DashboardLinks.incidentUrl(dashboardUrl, incidentId);
        var prompt = "@机器人 " + incidentId + " 提示词";
        var content = String.join(
            "\n",
            "**Incident**: " + incidentId,
            "**告警**: " + alertName,
            "**目标/机器**: "
                + NotificationTemplates.shortText(incident.get("target"), 160, "-")
                + " / "
                + NotificationTemplates.shortText(incident.get("machine_id"), 64, "-"),
            "**等级/状态**: " + severity
                + " / "
                + NotificationTemplates.shortText(incident.get("status"), 32, "-"),
            "**dsh-pi 诊断**: " + summary,
            "**建议**: " + recommendation,
            "**建议动作**: " + proposed + " · 风险: " + risk,
            "**人工介入原因**: "
                + NotificationTemplates.shortText(reason, 1000, "-"),
            "**处理链接**: " + link,
            "",
            "**群内追问用法**: `" + prompt + "`",
            "发送提示词会替代当前待审批方案（旧方案标记为 superseded），"
                + "且不代表批准任何方案；新分析仍按原策略和审批流程确认。"
        );
        return card(
            "AIOps 诊断 · " + incidentId,
            "orange",
            Redactor.redactText(content, NotificationTemplates.MAX_CONTENT),
            null
        );
    }

    private static Map<String, Object> card(
        String title,
        String template,
        String content,
        List<Map<String, Object>> actions
    ) {
        var headerTitle = new LinkedHashMap<String, Object>();
        headerTitle.put("tag", "plain_text");
        headerTitle.put("content", NotificationTemplates.truncate(title, 200));
        var header = new LinkedHashMap<String, Object>();
        header.put("title", headerTitle);
        header.put("template", template);
        var text = new LinkedHashMap<String, Object>();
        text.put("tag", "lark_md");
        text.put("content", content);
        var div = new LinkedHashMap<String, Object>();
        div.put("tag", "div");
        div.put("text", text);
        var elements = new ArrayList<Map<String, Object>>();
        elements.add(div);
        if (actions != null) {
            var actionBlock = new LinkedHashMap<String, Object>();
            actionBlock.put("tag", "action");
            actionBlock.put("actions", actions);
            elements.add(actionBlock);
        }
        var config = new LinkedHashMap<String, Object>();
        config.put("wide_screen_mode", true);
        var card = new LinkedHashMap<String, Object>();
        card.put("config", config);
        card.put("header", header);
        card.put("elements", elements);
        return card;
    }

    private static Map<String, Object> button(
        String label,
        String type,
        Map<String, Object> value
    ) {
        var text = new LinkedHashMap<String, Object>();
        text.put("tag", "plain_text");
        text.put("content", label);
        var button = new LinkedHashMap<String, Object>();
        button.put("tag", "button");
        button.put("text", text);
        button.put("type", type);
        button.put("value", value);
        return button;
    }

    private static Map<String, Object> openDashboardButton(String link) {
        var text = new LinkedHashMap<String, Object>();
        text.put("tag", "plain_text");
        text.put("content", "打开 Dashboard");
        var multiUrl = new LinkedHashMap<String, Object>();
        multiUrl.put("url", link);
        multiUrl.put("pc_url", link);
        multiUrl.put("android_url", link);
        multiUrl.put("ios_url", link);
        var button = new LinkedHashMap<String, Object>();
        button.put("tag", "button");
        button.put("text", text);
        button.put("type", "default");
        button.put("multi_url", multiUrl);
        return button;
    }
}
