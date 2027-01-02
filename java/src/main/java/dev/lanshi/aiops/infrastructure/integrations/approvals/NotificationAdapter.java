package dev.lanshi.aiops.infrastructure.integrations.approvals;

import java.util.Map;

/**
 * Builds sanitized notification payloads and sends them through a hub client.
 */
public final class NotificationAdapter {

    public record ApprovalDelivery(
        String callbackUrl,
        String channel,
        Object remediationResult,
        Integer actionTtlSeconds,
        Boolean actionsEnabled
    ) {

        public static ApprovalDelivery none() {
            return new ApprovalDelivery(null, null, null, null, null);
        }

        public static ApprovalDelivery remediation(Object remediationResult) {
            return new ApprovalDelivery(
                null,
                null,
                remediationResult,
                null,
                null
            );
        }
    }

    private final NotificationHubClient client;
    private final String dashboardUrl;
    private final String defaultChannel;
    private final String callbackUrl;
    private final boolean actionsEnabled;

    public NotificationAdapter(NotificationHubClient client) {
        this(
            client,
            "http://127.0.0.1:8080/dashboard/",
            null,
            null,
            true
        );
    }

    public NotificationAdapter(
        NotificationHubClient client,
        String dashboardUrl,
        String defaultChannel,
        String callbackUrl,
        boolean actionsEnabled
    ) {
        this.client = client;
        this.dashboardUrl = dashboardUrl;
        this.defaultChannel = defaultChannel;
        this.callbackUrl = callbackUrl;
        this.actionsEnabled = actionsEnabled;
    }

    public Map<String, Object> sendApproval(
        Map<String, ?> incident,
        Map<String, ?> approval
    ) {
        return sendApproval(incident, approval, ApprovalDelivery.none());
    }

    public Map<String, Object> sendApproval(
        Map<String, ?> incident,
        Map<String, ?> approval,
        ApprovalDelivery delivery
    ) {
        var effective = delivery == null
            ? ApprovalDelivery.none()
            : delivery;
        var callback = NotificationTemplates.isTruthy(effective.callbackUrl())
            ? effective.callbackUrl()
            : callbackUrl;
        var channel = NotificationTemplates.isTruthy(effective.channel())
            ? effective.channel()
            : defaultChannel;
        var includeActions = effective.actionsEnabled() == null
            ? actionsEnabled
            : effective.actionsEnabled();
        var ttl = effective.actionTtlSeconds() == null
            ? 3600
            : effective.actionTtlSeconds();
        var payload = NotificationTemplates.buildApprovalNotification(
            incident,
            approval,
            new NotificationTemplates.ApprovalOptions(
                dashboardUrl,
                callback,
                channel,
                effective.remediationResult(),
                ttl,
                includeActions
            )
        );
        return client.send(payload);
    }
}
