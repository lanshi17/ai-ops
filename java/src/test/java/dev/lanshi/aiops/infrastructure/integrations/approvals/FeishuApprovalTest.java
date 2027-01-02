package dev.lanshi.aiops.infrastructure.integrations.approvals;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import dev.lanshi.aiops.infrastructure.security.ApprovalParamsHash;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

class FeishuApprovalTest {

    private static final String CHAT_ID = "oc_ops_group";
    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );

    private static final class ScriptedTransport
        implements ApprovalHttpTransport {

        final List<Request> requests = new ArrayList<>();
        final List<Response> responses = new ArrayList<>();
        RuntimeException error;

        @Override
        public Response send(Request request) {
            requests.add(request);
            if (error != null) {
                throw error;
            }
            return responses.removeFirst();
        }
    }

    private static ApprovalHttpTransport.Response json(
        int status,
        Object value
    ) {
        return new ApprovalHttpTransport.Response(
            status,
            CODEC.write(value).getBytes(StandardCharsets.UTF_8)
        );
    }

    private static Map<String, Object> cardIncident() {
        var incident = new LinkedHashMap<String, Object>();
        incident.put("incident_id", "INC-2026-CARD1");
        incident.put("service", "payments");
        incident.put("target", "node-1");
        incident.put("machine_id", "node-1");
        incident.put("severity", "high");
        incident.put("alert", Map.of("alert_name", "HighErrorRate"));
        incident.put(
            "ai_diagnosis",
            Map.of(
                "diagnosis",
                "secret-free diagnosis",
                "recommendation",
                "restart"
            )
        );
        return incident;
    }

    private static Map<String, Object> cardApproval() {
        var approval = new LinkedHashMap<String, Object>();
        approval.put("approval_id", "apr-card-1");
        approval.put("approved_action", "service.restart");
        approval.put(
            "approved_params_hash",
            ApprovalParamsHash.paramsHash(Map.of("service", "payments"))
        );
        approval.put("expires_at", "2026-12-24T12:15:00Z");
        return approval;
    }

    @Test
    @SuppressWarnings("unchecked")
    void approvalCardBindsActionValuesAndDashboardLink() {
        var card = FeishuCardBuilder.buildApprovalCard(
            cardIncident(),
            cardApproval(),
            "https://aiops.example.invalid/dashboard/"
        );
        var header = (Map<String, Object>) card.get("header");
        var title = (Map<String, Object>) header.get("title");
        assertThat(String.valueOf(title.get("content")))
            .startsWith("AIOps 审批");
        var elements = (List<Map<String, Object>>) card.get("elements");
        var actions = (List<Map<String, Object>>) elements.get(1).get(
            "actions"
        );
        var approve = (Map<String, Object>) actions.get(0).get("value");
        var reject = (Map<String, Object>) actions.get(1).get("value");
        assertThat(approve)
            .containsEntry("kind", "approval_card")
            .containsEntry("decision", "approve")
            .containsEntry("approval_id", "apr-card-1")
            .containsEntry(
                "approved_params_hash",
                cardApproval().get("approved_params_hash")
            );
        assertThat(reject).containsEntry("decision", "reject");
        var multiUrl = (Map<String, Object>) actions.get(2).get(
            "multi_url"
        );
        assertThat(String.valueOf(multiUrl.get("url")))
            .endsWith("/dashboard/incidents/INC-2026-CARD1");
        var content = String.valueOf(
            ((Map<String, Object>) elements.get(0).get("text")).get(
                "content"
            )
        );
        assertThat(content)
            .contains("@机器人 INC-2026-CARD1")
            .contains("替代当前待审批方案");
    }

    @Test
    @SuppressWarnings("unchecked")
    void recoveryAndDiagnosticCardsAreButtonlessAndRedacted() {
        var recovery = FeishuCardBuilder.buildRecoveryFeedbackCard(
            cardIncident(),
            "service.restart",
            true,
            "https://aiops.example.invalid/dashboard/"
        );
        var recoveryElements = (List<Map<String, Object>>) recovery.get(
            "elements"
        );
        assertThat(recoveryElements).hasSize(1);
        assertThat(
            ((Map<String, Object>) recovery.get("header")).get("template")
        ).isEqualTo("green");

        var incident = cardIncident();
        incident.put(
            "ai_diagnosis",
            Map.of(
                "diagnosis",
                "needs password=supersecretvalue",
                "recommendation",
                "inspect"
            )
        );
        var diagnostic = FeishuCardBuilder.buildTriageDiagnosticCard(
            incident,
            "manual approval token=must-not-leak",
            "https://aiops.example.invalid/dashboard/",
            Map.of(
                "diagnosis",
                "needs password=supersecretvalue",
                "proposed_action",
                "service.restart",
                "risk_level",
                "high"
            ),
            null
        );
        var diagnosticContent = String.valueOf(
            ((Map<String, Object>) ((List<Map<String, Object>>) diagnostic.get(
                "elements"
            )).getFirst().get("text")).get("content")
        );
        assertThat(diagnosticContent)
            .contains("@机器人 INC-2026-CARD1 提示词")
            .doesNotContain("supersecretvalue")
            .doesNotContain("must-not-leak");
    }

    @Test
    void clientCachesTenantTokenRepliesAndSendsCards() {
        var transport = new ScriptedTransport();
        transport.responses.add(
            json(
                200,
                Map.of(
                    "code",
                    0,
                    "tenant_access_token",
                    "t-token",
                    "expire",
                    7200
                )
            )
        );
        transport.responses.add(
            json(200, Map.of("code", 0, "data", Map.of("message_id", "om_reply")))
        );
        transport.responses.add(
            json(200, Map.of("code", 0, "data", Map.of("message_id", "om_reply")))
        );
        transport.responses.add(
            json(
                200,
                Map.of("code", 0, "data", Map.of("message_id", "om_card_sent"))
            )
        );
        var client = new FeishuClient(
            "cli_test",
            "secret",
            "https://open.feishu.cn",
            10.0,
            transport
        );
        assertThat(client.replyText("om_1", "已创建 Incident INC-1"))
            .isEqualTo("om_reply");
        assertThat(client.replyText("om_1", "再次回复"))
            .isEqualTo("om_reply");
        var card = Map.<String, Object>of(
            "header",
            Map.of("title", Map.of("content", "AIOps 审批"))
        );
        assertThat(client.sendCard(CHAT_ID, card))
            .isEqualTo("om_card_sent");
        assertThat(transport.requests).hasSize(4);
        assertThat(transport.requests.getFirst().uri().getPath())
            .isEqualTo("/open-apis/auth/v3/tenant_access_token/internal");
        assertThat(CODEC.readMap(transport.requests.getFirst().body()))
            .containsEntry("app_id", "cli_test")
            .containsEntry("app_secret", "secret");
        var replyRequest = transport.requests.get(1);
        assertThat(replyRequest.uri().getPath())
            .isEqualTo("/open-apis/im/v1/messages/om_1/reply");
        assertThat(replyRequest.headers())
            .containsEntry("Authorization", "Bearer t-token");
        var replyBody = CODEC.readMap(replyRequest.body());
        assertThat(replyBody).containsEntry("msg_type", "text");
        assertThat(CODEC.readMap(String.valueOf(replyBody.get("content"))))
            .containsEntry("text", "已创建 Incident INC-1");
        var cardRequest = transport.requests.get(3);
        assertThat(cardRequest.uri().toString())
            .contains(
                "/open-apis/im/v1/messages?receive_id_type=chat_id"
            );
        var cardBody = CODEC.readMap(cardRequest.body());
        assertThat(cardBody)
            .containsEntry("receive_id", CHAT_ID)
            .containsEntry("msg_type", "interactive");
        assertThat(
            CODEC.readMap(String.valueOf(cardBody.get("content")))
                .get("header")
        ).isNotNull();
        client.close();
    }

    @Test
    void clientReportsApiAndConfigurationErrors() {
        var transport = new ScriptedTransport();
        transport.responses.add(
            json(
                400,
                Map.of("code", 99991663, "msg", "bad app")
            )
        );
        var client = new FeishuClient(
            "cli_test",
            "secret",
            "https://open.feishu.cn",
            10.0,
            transport
        );
        assertThatThrownBy(() -> client.replyText("om_1", "hello"))
            .isInstanceOf(FeishuApiException.class)
            .hasMessageContaining("Feishu tenant token request failed");

        var cardTransport = new ScriptedTransport();
        cardTransport.responses.add(
            json(
                200,
                Map.of("code", 0, "tenant_access_token", "t")
            )
        );
        cardTransport.responses.add(
            json(400, Map.of("code", 99, "msg", "bad card"))
        );
        var failing = new FeishuClient(
            "app-id",
            "app-secret",
            "https://open.feishu.cn",
            10.0,
            cardTransport
        );
        assertThatThrownBy(() ->
            failing.sendCard(CHAT_ID, Map.of("header", Map.of()))
        )
            .isInstanceOf(FeishuApiException.class)
            .hasMessageContaining("Feishu card send failed");

        assertThatThrownBy(() ->
            new FeishuClient(
                "",
                "secret",
                "https://open.feishu.cn",
                10.0,
                new ScriptedTransport()
            )
        ).isInstanceOf(FeishuNotConfiguredException.class);
    }
}
