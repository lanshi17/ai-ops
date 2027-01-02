package dev.lanshi.aiops.infrastructure.integrations.approvals;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import dev.lanshi.aiops.infrastructure.security.ApprovalParamsHash;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

class ApprovalNotificationTest {

    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );

    private static final class FakeTransport
        implements ApprovalHttpTransport {

        final List<Request> requests = new ArrayList<>();
        Response response;
        RuntimeException error;

        @Override
        public Response send(Request request) {
            requests.add(request);
            if (error != null) {
                throw error;
            }
            return response;
        }
    }

    private static Map<String, Object> incident() {
        var incident = new LinkedHashMap<String, Object>();
        incident.put("incident_id", "INC-2026-NOTIFY");
        incident.put("service", "payments");
        incident.put("target", "node-1");
        incident.put("machine_id", "node-1");
        incident.put("severity", "critical");
        incident.put("alert", Map.of("alert_name", "HighErrorRate"));
        var diagnosis = new LinkedHashMap<String, Object>();
        diagnosis.put(
            "diagnosis",
            "worker stuck; token=supersecretvalue"
        );
        diagnosis.put("recommendation", "restart worker");
        diagnosis.put("proposed_action", "service.restart");
        diagnosis.put("risk_level", "high");
        incident.put("ai_diagnosis", diagnosis);
        return incident;
    }

    private static Map<String, Object> approval() {
        var approval = new LinkedHashMap<String, Object>();
        approval.put("approval_id", "apr-notify-template");
        approval.put("approved_action", "service.restart");
        approval.put(
            "approved_params_hash",
            ApprovalParamsHash.paramsHash(Map.of("service", "payments"))
        );
        approval.put("expires_at", "2026-12-21T08:00:00Z");
        return approval;
    }

    @Test
    void approvalTemplateRedactsSecretsAndCapsPayloadFields() {
        var payload = NotificationTemplates.buildApprovalNotification(
            incident(),
            approval(),
            new NotificationTemplates.ApprovalOptions(
                "https://aiops.example.invalid/dashboard/",
                "https://aiops.example.invalid/api/v1/callbacks/notification-hub",
                "default",
                Map.of(
                    "success",
                    false,
                    "error",
                    "token=must-not-leak"
                ),
                600,
                true
            )
        );
        var content = String.valueOf(payload.get("content"));
        assertThat(content)
            .contains("INC-2026-NOTIFY")
            .contains("HighErrorRate")
            .contains("node-1")
            .contains("service.restart")
            .contains(
                "https://aiops.example.invalid/dashboard/incidents/INC-2026-NOTIFY"
            )
            .doesNotContain("supersecretvalue")
            .doesNotContain("must-not-leak")
            .contains("REDACTED");
        assertThat(payload)
            .containsEntry("actions", true)
            .containsEntry("action_ttl_seconds", 600)
            .containsEntry(
                "callback_url",
                "https://aiops.example.invalid/api/v1/callbacks/notification-hub"
            )
            .containsEntry("level", "error")
            .containsEntry("channel", "default");
        assertThat(String.valueOf(payload.get("title")).length())
            .isLessThanOrEqualTo(200);
        assertThat(content.length()).isLessThanOrEqualTo(5000);
        var metadataBytes = CODEC.write(payload.get("metadata"))
            .getBytes(StandardCharsets.UTF_8)
            .length;
        assertThat(metadataBytes).isLessThanOrEqualTo(4096);
    }

    @Test
    void genericNotificationOmitsActionCallbackFields() {
        var payload = NotificationTemplates.buildApprovalNotification(
            incident(),
            approval(),
            new NotificationTemplates.ApprovalOptions(
                "https://aiops.example.invalid/dashboard/",
                "https://aiops.example.invalid/api/v1/callbacks/notification-hub",
                "default",
                null,
                3600,
                false
            )
        );
        assertThat(payload)
            .containsKeys(
                "title",
                "content",
                "level",
                "channel",
                "tags",
                "metadata",
                "type"
            )
            .doesNotContainKeys(
                "actions",
                "action_ttl_seconds",
                "callback_url"
            );
        assertThat(payload.keySet()).containsExactlyInAnyOrder(
            "title",
            "content",
            "level",
            "channel",
            "tags",
            "metadata",
            "type"
        );
    }

    @Test
    void escalationRecoveryAndDiagnosisTemplatesStaySanitized() {
        var escalation =
            NotificationTemplates.buildTriageEscalationNotification(
                incident(),
                "approval required token=must-not-leak",
                new NotificationTemplates.EscalationOptions(
                    "https://aiops.example.invalid/dashboard/",
                    null,
                    Map.of(
                        "diagnosis",
                        "needs human password=supersecretvalue",
                        "recommendation",
                        "restart"
                    ),
                    "service.restart"
                )
            );
        assertThat(String.valueOf(escalation.get("title")))
            .contains("[AIOps 人工介入]");
        assertThat(String.valueOf(escalation.get("content")))
            .doesNotContain("supersecretvalue")
            .doesNotContain("must-not-leak");

        var recovery =
            NotificationTemplates.buildRecoveryFeedbackNotification(
                incident(),
                "service.restart",
                true,
                "https://aiops.example.invalid/dashboard/"
            );
        assertThat(String.valueOf(recovery.get("content")))
            .contains("健康检查已确认恢复")
            .doesNotContain("supersecretvalue");
        assertThat(recovery.get("tags")).asInstanceOf(
            org.assertj.core.api.InstanceOfAssertFactories.LIST
        ).contains("recovered");

        var output = new LinkedHashMap<String, Object>();
        output.put("incident_id", "INC-2026-NOTIFY");
        output.put("diagnosis", "worker stuck token=must-not-leak");
        output.put("recommendation", "restart");
        output.put("proposed_action", "service.restart");
        output.put("risk_level", "high");
        output.put("require_human", true);
        output.put("confidence", 0.82);
        var diagnosis = NotificationTemplates.buildDiagnosisNotification(
            incident(),
            output,
            "https://aiops.example.invalid/dashboard/",
            "default"
        );
        assertThat(String.valueOf(diagnosis.get("content")))
            .contains("service.restart")
            .doesNotContain("must-not-leak");
        assertThat(diagnosis)
            .containsEntry("level", "error")
            .containsEntry("channel", "default");
    }

    @Test
    void hubClientPostsPayloadAndMapsErrors() {
        var transport = new FakeTransport();
        var responseBody = new LinkedHashMap<String, Object>();
        responseBody.put("accepted", true);
        responseBody.put("delivered", true);
        responseBody.put(
            "action",
            Map.of("id", "notify-action-created")
        );
        transport.response = new ApprovalHttpTransport.Response(
            200,
            CODEC.write(responseBody).getBytes(StandardCharsets.UTF_8)
        );
        var client = new NotificationHubClient(
            "http://notify.test/",
            "notify-token-for-test",
            10.0,
            transport
        );
        var payload = new LinkedHashMap<String, Object>();
        payload.put("title", "test");
        payload.put("actions", true);
        var response = client.send(payload);
        assertThat(String.valueOf(response.get("action")))
            .contains("notify-action-created");
        assertThat(transport.requests).hasSize(1);
        var request = transport.requests.getFirst();
        assertThat(request.uri().toString())
            .isEqualTo("http://notify.test/notify");
        assertThat(request.headers())
            .containsEntry("Authorization", "Bearer notify-token-for-test");
        assertThat(CODEC.readMap(request.body()))
            .containsEntry("title", "test")
            .containsEntry("actions", true);

        transport.response = new ApprovalHttpTransport.Response(
            424,
            CODEC.write(
                Map.of("delivered", false, "error", "channel down")
            ).getBytes(StandardCharsets.UTF_8)
        );
        assertThatThrownBy(() -> client.send(payload))
            .isInstanceOfSatisfying(NotificationError.class, error -> {
                assertThat(error.code()).isEqualTo("NOTIFICATION_FAILED");
                assertThat(error.statusCode()).isEqualTo(424);
            });

        var timeoutTransport = new FakeTransport();
        timeoutTransport.error = new ApprovalHttpTransportException(
            true,
            "timeout",
            new RuntimeException("timeout")
        );
        var timeoutClient = new NotificationHubClient(
            "http://notify.test",
            "token",
            1.0,
            timeoutTransport
        );
        assertThatThrownBy(() -> timeoutClient.send(payload))
            .isInstanceOfSatisfying(NotificationError.class, error ->
                assertThat(error.code()).isEqualTo("NOTIFICATION_TIMEOUT")
            );
        var noToken = new NotificationHubClient(
            "http://notify.test",
            null,
            1.0,
            new FakeTransport()
        );
        assertThatThrownBy(() -> noToken.send(payload))
            .isInstanceOfSatisfying(NotificationError.class, error ->
                assertThat(error.code())
                    .isEqualTo("NOTIFICATION_NOT_CONFIGURED")
            );
    }

    @Test
    void adapterAppliesDefaultsAndActionFlag() {
        var transport = new FakeTransport();
        transport.response = new ApprovalHttpTransport.Response(
            200,
            CODEC.write(Map.of("delivered", true, "accepted", true))
                .getBytes(StandardCharsets.UTF_8)
        );
        var adapter = new NotificationAdapter(
            new NotificationHubClient(
                "http://notify.test",
                "token",
                10.0,
                transport
            ),
            "https://aiops.example.invalid/dashboard/",
            "default",
            "https://aiops.example.invalid/api/v1/callbacks/notification-hub",
            false
        );
        adapter.sendApproval(incident(), approval());
        var body = CODEC.readMap(
            transport.requests.getFirst().body()
        );
        assertThat(body)
            .containsEntry("channel", "default")
            .doesNotContainKeys(
                "actions",
                "action_ttl_seconds",
                "callback_url"
            );
    }
}
