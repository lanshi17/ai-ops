package dev.lanshi.aiops.workers.triage;

import static org.assertj.core.api.Assertions.assertThat;

import dev.lanshi.aiops.domain.time.Timestamps;
import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.execution.registry.DefaultActionRegistry;
import dev.lanshi.aiops.infrastructure.integrations.ai.AiDiagnosisClient;
import dev.lanshi.aiops.infrastructure.integrations.ai.OpenClawError;
import dev.lanshi.aiops.infrastructure.integrations.approvals.ApprovalHttpTransport;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import dev.lanshi.aiops.infrastructure.security.ApprovalParamsHash;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

class TriageWorkerTest {

    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );
    private static final Instant NOW = Instant.parse(
        "2026-12-29T12:00:00Z"
    );

    private static final class FakeTransport
        implements ApprovalHttpTransport {

        final List<Request> requests = new ArrayList<>();
        final List<Response> responses = new ArrayList<>();

        @Override
        public Response send(Request request) {
            requests.add(request);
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

    private static Settings settings() {
        var env = new LinkedHashMap<String, String>();
        env.put("AIOPS_API_TOKEN", "test-token");
        env.put(
            "AIOPS_DASHBOARD_URL",
            "https://dash.example/dashboard/"
        );
        env.put("AIOPS_TRIAGE_MACHINE_ID", "lanshi-dev");
        env.put("AIOPS_TRIAGE_NOTIFICATION_CHANNEL", "feishu");
        env.put("AIOPS_NOTIFICATION_ACTIONS_ENABLED", "false");
        return Settings.fromEnv(env);
    }

    private static Map<String, Object> incident(String status) {
        var item = new LinkedHashMap<String, Object>();
        item.put("incident_id", "INC-2026-TRIAGE001");
        item.put("status", status);
        item.put("source", "alertmanager");
        item.put("service", "payments");
        item.put("target", "lanshi-dev");
        item.put("severity", "high");
        item.put("alert", Map.of("alert_name", "HighErrorRate"));
        item.put("created_at", Timestamps.isoformatZ(NOW));
        return item;
    }

    private static Map<String, Object> diagnosisOutput() {
        var output = new LinkedHashMap<String, Object>();
        output.put("incident_id", "INC-2026-TRIAGE001");
        output.put("diagnosis", "worker stuck");
        output.put("confidence", 0.82);
        output.put("recommendation", "restart service");
        output.put("proposed_action", "service.restart");
        output.put("risk_level", "low");
        output.put("require_human", false);
        output.put(
            "evidence",
            List.of(Map.of("kind", "log", "ref", "redacted-ref-1"))
        );
        output.put("reasoning_summary", "stale worker");
        output.put("proposed_params", Map.of("service", "payments"));
        return output;
    }

    @Test
    void diagnosesIncidentAndSendsApprovalNotification() {
        var transport = new FakeTransport();
        transport.responses.add(
            json(
                200,
                Map.of("items", List.of(incident("RECEIVED")))
            )
        );
        transport.responses.add(
            json(200, Map.of("status", "REMEDIATING"))
        );
        transport.responses.add(
            json(200, Map.of("status", "AI_ANALYZING"))
        );
        transport.responses.add(
            json(200, Map.of("items", List.of()))
        );
        transport.responses.add(
            json(
                200,
                Map.of(
                    "incident_id",
                    "INC-2026-TRIAGE001",
                    "next_status",
                    "AWAITING_HUMAN",
                    "approval",
                    Map.of("approval_id", "apr-test-1")
                )
            )
        );
        var awaiting = incident("AWAITING_HUMAN");
        awaiting.put(
            "ai_diagnosis",
            Map.of(
                "diagnosis",
                "worker stuck",
                "proposed_action",
                "service.restart"
            )
        );
        transport.responses.add(json(200, awaiting));
        var approval = new LinkedHashMap<String, Object>();
        approval.put("approval_id", "apr-test-1");
        approval.put("approved_action", "service.restart");
        approval.put(
            "approved_params_hash",
            ApprovalParamsHash.paramsHash(
                Map.of("service", "payments")
            )
        );
        approval.put("decision", "pending");
        approval.put("expires_at", "2026-12-29T12:15:00Z");
        transport.responses.add(
            json(200, Map.of("approvals", List.of(approval)))
        );
        transport.responses.add(
            json(200, Map.of("items", List.of()))
        );
        var notifications = new ArrayList<Map<String, Object>>();
        var settings = settings();
        var worker = new TriageWorker(
            settings,
            new IncidentApiClient(
                "http://api.test",
                "test-token",
                20.0,
                transport
            ),
            DefaultActionRegistry.build(),
            input -> diagnosisOutput(),
            payload -> {
                notifications.add(payload);
                return Map.of("delivered", true);
            },
            new TriageStateStore(":memory:")
        );
        var summary = worker.pollOnce(NOW);
        assertThat(summary)
            .containsEntry("pending", 1)
            .containsEntry("diagnosed", 1)
            .containsEntry("awaiting_human", 1)
            .containsEntry("notified", 1)
            .containsEntry("ai_calls", 1);
        assertThat(notifications).hasSize(1);
        var payload = notifications.getFirst();
        assertThat(String.valueOf(payload.get("content")))
            .contains("待审批动作: service.restart")
            .contains(
                "https://dash.example/dashboard/incidents/INC-2026-TRIAGE001"
            );
        assertThat(payload)
            .containsEntry("channel", "feishu")
            .doesNotContainKey("actions");
        worker.close();
    }

    @Test
    void escalatesAiFailureAndSendsEscalationNotification() {
        var transport = new FakeTransport();
        transport.responses.add(
            json(
                200,
                Map.of("items", List.of(incident("RECEIVED")))
            )
        );
        transport.responses.add(
            json(200, Map.of("status", "REMEDIATING"))
        );
        transport.responses.add(
            json(200, Map.of("status", "AI_ANALYZING"))
        );
        transport.responses.add(
            json(200, Map.of("items", List.of()))
        );
        transport.responses.add(
            json(200, incident("AI_ANALYZING"))
        );
        transport.responses.add(
            json(200, Map.of("status", "ESCALATED"))
        );
        var escalated = incident("ESCALATED");
        escalated.put(
            "ai_diagnosis",
            Map.of(
                "diagnosis",
                "worker stuck",
                "proposed_action",
                "service.restart"
            )
        );
        transport.responses.add(json(200, escalated));
        transport.responses.add(
            json(200, Map.of("items", List.of()))
        );
        var notifications = new ArrayList<Map<String, Object>>();
        AiDiagnosisClient failing = input -> {
            throw new OpenClawError(
                "AI_INVALID_OUTPUT",
                "bad JSON output"
            );
        };
        var worker = new TriageWorker(
            settings(),
            new IncidentApiClient(
                "http://api.test",
                "test-token",
                20.0,
                transport
            ),
            DefaultActionRegistry.build(),
            failing,
            payload -> {
                notifications.add(payload);
                return Map.of("delivered", true);
            },
            new TriageStateStore(":memory:")
        );
        var summary = worker.pollOnce(NOW);
        assertThat(summary)
            .containsEntry("escalated", 1)
            .containsEntry("notified", 1)
            .containsEntry("ai_errors", 1);
        assertThat(notifications).hasSize(1);
        assertThat(String.valueOf(notifications.getFirst().get("content")))
            .contains("dsh-pi 诊断失败")
            .contains("bad JSON output");
        worker.close();
    }

    @Test
    void approvalCardModeSendsFeishuCardAndBindsThread() {
        var transport = new FakeTransport();
        transport.responses.add(
            json(
                200,
                Map.of("items", List.of(incident("RECEIVED")))
            )
        );
        transport.responses.add(
            json(200, Map.of("status", "REMEDIATING"))
        );
        transport.responses.add(
            json(200, Map.of("status", "AI_ANALYZING"))
        );
        transport.responses.add(
            json(200, Map.of("items", List.of()))
        );
        transport.responses.add(
            json(
                200,
                Map.of(
                    "incident_id",
                    "INC-2026-TRIAGE001",
                    "next_status",
                    "AWAITING_HUMAN",
                    "approval",
                    Map.of("approval_id", "apr-card-1")
                )
            )
        );
        var awaiting = incident("AWAITING_HUMAN");
        awaiting.put(
            "ai_diagnosis",
            Map.of(
                "diagnosis",
                "worker stuck",
                "proposed_action",
                "service.restart"
            )
        );
        transport.responses.add(json(200, awaiting));
        var approval = new LinkedHashMap<String, Object>();
        approval.put("approval_id", "apr-card-1");
        approval.put("approved_action", "service.restart");
        approval.put(
            "approved_params_hash",
            ApprovalParamsHash.paramsHash(
                Map.of("service", "payments")
            )
        );
        approval.put("decision", "pending");
        approval.put("expires_at", "2026-12-29T12:15:00Z");
        transport.responses.add(
            json(200, Map.of("approvals", List.of(approval)))
        );
        transport.responses.add(json(200, Map.of("ok", true)));
        transport.responses.add(
            json(200, Map.of("items", List.of()))
        );
        var env = new LinkedHashMap<String, String>();
        env.put("AIOPS_API_TOKEN", "test-token");
        env.put(
            "AIOPS_DASHBOARD_URL",
            "https://dash.example/dashboard/"
        );
        env.put("AIOPS_TRIAGE_MACHINE_ID", "lanshi-dev");
        env.put(
            "AIOPS_FEISHU_APPROVAL_CARDS_ENABLED",
            "true"
        );
        env.put("AIOPS_FEISHU_APPROVAL_CHAT_ID", "oc_chat");
        var cards = new ArrayList<Map<String, Object>>();
        var worker = new TriageWorker(
            Settings.fromEnv(env),
            new IncidentApiClient(
                "http://api.test",
                "test-token",
                20.0,
                transport
            ),
            DefaultActionRegistry.build(),
            input -> diagnosisOutput(),
            payload -> Map.of("delivered", true),
            new TriageStateStore(":memory:"),
            null,
            (chatId, card) -> {
                cards.add(
                    Map.of(
                        "chat_id",
                        chatId,
                        "card",
                        card
                    )
                );
                return "om_card_1";
            }
        );
        var summary = worker.pollOnce(NOW);
        assertThat(summary)
            .containsEntry("notified", 1)
            .containsEntry("awaiting_human", 1);
        assertThat(cards).hasSize(1);
        var sentCard = cards.getFirst();
        assertThat(sentCard).containsEntry("chat_id", "oc_chat");
        @SuppressWarnings("unchecked")
        var card = (Map<String, Object>) sentCard.get("card");
        assertThat(String.valueOf(card.get("header")))
            .contains("AIOps 审批");
        var bindRequest = transport.requests.get(7);
        assertThat(bindRequest.uri().getPath())
            .isEqualTo(
                "/api/v1/incidents/INC-2026-TRIAGE001/feishu-thread"
            );
        assertThat(CODEC.readMap(bindRequest.body()))
            .containsEntry("chat_id", "oc_chat")
            .containsEntry("message_id", "om_card_1");
        worker.close();
    }
}
