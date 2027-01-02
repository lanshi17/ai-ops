package dev.lanshi.aiops.infrastructure.integrations.ai;

import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.integrations.approvals.ApprovalHttpTransport;
import dev.lanshi.aiops.infrastructure.integrations.approvals.JdkApprovalHttpTransport;
import dev.lanshi.aiops.infrastructure.integrations.approvals.NotificationAdapter;
import dev.lanshi.aiops.infrastructure.integrations.approvals.NotificationError;
import dev.lanshi.aiops.infrastructure.integrations.approvals.NotificationHubClient;
import dev.lanshi.aiops.infrastructure.integrations.approvals.NotificationTemplates;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * notification-hub delivery for the local dsh-pi CLI: approval actions when a
 * pending approval exists, otherwise a generic diagnosis notification.
 */
public final class NotificationHubDshPiNotifier implements DshPiNotifier {

    private final Settings settings;
    private final ApprovalHttpTransport transport;

    public NotificationHubDshPiNotifier(Settings settings) {
        this(settings, new JdkApprovalHttpTransport());
    }

    public NotificationHubDshPiNotifier(
        Settings settings,
        ApprovalHttpTransport transport
    ) {
        this.settings = settings;
        this.transport = transport;
    }

    @Override
    public Map<String, Object> send(
        Map<String, Object> incident,
        Map<String, Object> output,
        Map<String, Object> approval
    ) {
        if (
            settings.notificationHubToken() == null
                || settings.notificationHubToken().isEmpty()
        ) {
            throw new NotificationError(
                "NOTIFICATION_NOT_CONFIGURED",
                "notification-hub token is not configured"
            );
        }
        var client = new NotificationHubClient(
            settings.notificationHubUrl(),
            settings.notificationHubToken(),
            10.0,
            transport
        );
        try {
            if (approval != null && !approval.isEmpty()) {
                var adapter = new NotificationAdapter(
                    client,
                    settings.dashboardUrl(),
                    settings.notificationChannel(),
                    null,
                    settings.notificationActionsEnabled()
                );
                var remediation = new LinkedHashMap<String, Object>();
                remediation.put("diagnosis", output.get("diagnosis"));
                return adapter.sendApproval(
                    incident,
                    approval,
                    NotificationAdapter.ApprovalDelivery.remediation(
                        remediation
                    )
                );
            }
            return client.send(
                NotificationTemplates.buildDiagnosisNotification(
                    incident,
                    output,
                    settings.dashboardUrl(),
                    settings.notificationChannel()
                )
            );
        } finally {
            client.close();
        }
    }
}
