package dev.lanshi.aiops.infrastructure.integrations.ai;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.integrations.approvals.ApprovalHttpTransport;
import dev.lanshi.aiops.infrastructure.integrations.approvals.NotificationError;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

class DshPiNotifierTest {

    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );

    private static final class FakeTransport
        implements ApprovalHttpTransport {

        final List<Request> requests = new ArrayList<>();
        Response response = new Response(
            200,
            "{\"accepted\":true,\"delivered\":true}"
                .getBytes(StandardCharsets.UTF_8)
        );

        @Override
        public Response send(Request request) {
            requests.add(request);
            return response;
        }
    }

    private static Settings settings() {
        return Settings.fromEnv(
            Map.of(
                "AIOPS_NOTIFICATION_HUB_URL",
                "http://notify.test",
                "AIOPS_NOTIFICATION_HUB_TOKEN",
                "hub-token",
                "AIOPS_NOTIFICATION_CHANNEL",
                "default"
            )
        );
    }

    private static Map<String, Object> incident() {
        var incident = new LinkedHashMap<String, Object>();
        incident.put("incident_id", "INC-2026-DSH001");
        incident.put("machine_id", "lanshi-dev");
        incident.put("target", "node-1");
        incident.put("severity", "high");
        incident.put("service", "payments");
        incident.put("alert", Map.of("alert_name", "HighErrorRate"));
        return incident;
    }

    private static Map<String, Object> output() {
        var output = new LinkedHashMap<String, Object>();
        output.put("incident_id", "INC-2026-DSH001");
        output.put("diagnosis", "service is unhealthy");
        output.put("recommendation", "restart");
        output.put("proposed_action", "service.restart");
        output.put("risk_level", "medium");
        output.put("require_human", true);
        output.put("confidence", 0.82);
        return output;
    }

    @Test
    void approvalBranchSendsActionNotificationWithRemediationSummary() {
        var transport = new FakeTransport();
        var approval = new LinkedHashMap<String, Object>();
        approval.put("approval_id", "apr-test-1");
        approval.put("approved_action", "service.restart");
        approval.put(
            "approved_params_hash",
            "sha256:" + "a".repeat(64)
        );
        approval.put("expires_at", "2026-12-21T08:00:00Z");
        var notifier = new NotificationHubDshPiNotifier(
            settings(),
            transport
        );
        var response = notifier.send(incident(), output(), approval);
        assertThat(response).containsEntry("delivered", true);
        var request = transport.requests.getFirst();
        assertThat(request.uri().toString())
            .isEqualTo("http://notify.test/notify");
        assertThat(request.headers())
            .containsEntry("Authorization", "Bearer hub-token");
        var body = CODEC.readMap(request.body());
        assertThat(body)
            .containsEntry("actions", true)
            .containsEntry("action_ttl_seconds", 3600)
            .containsEntry("channel", "default")
            .containsEntry("level", "error");
        assertThat(String.valueOf(body.get("content")))
            .contains("service.restart")
            .contains("service is unhealthy");
        @SuppressWarnings("unchecked")
        var metadata = (Map<String, Object>) body.get("metadata");
        assertThat(metadata).containsEntry("approval_id", "apr-test-1");
    }

    @Test
    void diagnosisBranchUsesOnlyGenericHubFields() {
        var transport = new FakeTransport();
        var notifier = new NotificationHubDshPiNotifier(
            settings(),
            transport
        );
        notifier.send(incident(), output(), null);
        var body = CODEC.readMap(transport.requests.getFirst().body());
        assertThat(body.keySet()).containsExactlyInAnyOrder(
            "title",
            "content",
            "level",
            "channel",
            "tags",
            "metadata",
            "type"
        );
        assertThat(String.valueOf(body.get("title")))
            .contains("INC-2026-DSH001");
        assertThat(String.valueOf(body.get("content")))
            .contains("service.restart");
        assertThat(body).containsEntry("level", "error");
        assertThat(body).containsEntry("channel", "default");
    }

    @Test
    void missingTokenProducesNotificationNotConfigured() {
        var notifier = new NotificationHubDshPiNotifier(
            Settings.fromEnv(Map.of()),
            new FakeTransport()
        );
        assertThatThrownBy(() ->
            notifier.send(incident(), output(), null)
        ).isInstanceOfSatisfying(NotificationError.class, error ->
            assertThat(error.code())
                .isEqualTo("NOTIFICATION_NOT_CONFIGURED")
        );
    }
}
