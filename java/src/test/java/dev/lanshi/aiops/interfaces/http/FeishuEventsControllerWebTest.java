package dev.lanshi.aiops.interfaces.http;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import dev.lanshi.aiops.application.feishu.FeishuService;
import dev.lanshi.aiops.application.identity.UserService;
import dev.lanshi.aiops.application.incident.IncidentService;
import dev.lanshi.aiops.application.jobs.JobService;
import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.integrations.ai.AiPolicyService;
import dev.lanshi.aiops.infrastructure.integrations.approvals.FeishuReplyClient;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import dev.lanshi.aiops.infrastructure.persistence.Database;
import dev.lanshi.aiops.infrastructure.persistence.IdentityRepository;
import dev.lanshi.aiops.infrastructure.persistence.IncidentRepository;
import dev.lanshi.aiops.infrastructure.security.ApprovalParamsHash;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.http.MediaType;
import org.springframework.http.converter.json.JacksonJsonHttpMessageConverter;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.cfg.DateTimeFeature;
import tools.jackson.databind.json.JsonMapper;

class FeishuEventsControllerWebTest {

    private static final String TOKEN = "test-api-token";
    private static final String VERIFICATION_TOKEN =
        "test-feishu-verification-token";
    private static final String ENCRYPT_KEY =
        "test-feishu-encrypt-key";
    private static final String CHAT_ID = "oc_ops_group";
    private static final String USER_OPEN_ID = "ou_oncall_user";
    private static final String BOT_OPEN_ID = "ou_ops_bot";

    @TempDir
    Path tempDir;

    private Settings settings;
    private Database database;
    private JsonCodec codec;
    private JsonMapper mapper;
    private IncidentService incidentService;
    private IncidentRepository repository;
    private FakeReplyClient replyClient;
    private MockMvc mockMvc;

    private static final class FakeReplyClient
        implements FeishuReplyClient {

        final List<String[]> replies = new ArrayList<>();
        RuntimeException error;

        @Override
        public String replyText(String messageId, String text) {
            if (error != null) {
                throw error;
            }
            replies.add(new String[] {messageId, text});
            return "om_reply_" + replies.size();
        }
    }

    @BeforeEach
    void setUp() {
        settings = feishuSettings(tempDir.resolve("feishu.db"));
        database = Database.open(settings);
        database.initializeSchema(settings);
        mapper = JsonMapper.builder()
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .disable(DateTimeFeature.WRITE_DATES_AS_TIMESTAMPS)
            .build();
        codec = new JsonCodec(mapper);
        repository = new IncidentRepository(database, codec);
        var jobService = new JobService(database, repository, settings);
        incidentService = new IncidentService(
            database,
            repository,
            settings,
            jobService,
            new AiPolicyService(settings)
        );
        replyClient = new FakeReplyClient();
        var userService = new UserService(
            database,
            new IdentityRepository(database, codec)
        );
        var feishuService = new FeishuService(
            settings,
            incidentService,
            repository,
            replyClient
        );
        mockMvc = buildMvc(
            settings,
            new IncidentsController(
                incidentService,
                new RequestAuthenticator(settings, userService)
            ),
            new FeishuEventsController(settings, feishuService)
        );
    }

    @AfterEach
    void tearDown() {
        database.close();
    }

    private Settings feishuSettings(Path dbPath) {
        var env = new LinkedHashMap<String, String>();
        env.put("AIOPS_DATABASE_URL", "sqlite:///" + dbPath);
        env.put("AIOPS_API_TOKEN", TOKEN);
        env.put(
            "AIOPS_FEISHU_EVENT_VERIFICATION_TOKEN",
            VERIFICATION_TOKEN
        );
        env.put("AIOPS_FEISHU_EVENT_ENCRYPT_KEY", ENCRYPT_KEY);
        env.put("AIOPS_FEISHU_ALLOWED_CHAT_IDS", CHAT_ID);
        env.put("AIOPS_FEISHU_ALLOWED_OPEN_IDS", USER_OPEN_ID);
        env.put("AIOPS_FEISHU_APPROVAL_CHAT_ID", CHAT_ID);
        env.put("AIOPS_FEISHU_BOT_OPEN_ID", BOT_OPEN_ID);
        env.put("AIOPS_FEISHU_DEFAULT_TARGET", "lanshi-dev");
        env.put("AIOPS_FEISHU_DEFAULT_SERVICE", "feishu-ops");
        env.put("AIOPS_FEISHU_DEFAULT_SEVERITY", "high");
        env.put(
            "AIOPS_DASHBOARD_URL",
            "https://aiops.example.invalid/dashboard/"
        );
        return Settings.fromEnv(env);
    }

    private MockMvc buildMvc(
        Settings activeSettings,
        IncidentsController incidents,
        FeishuEventsController feishu
    ) {
        return MockMvcBuilders.standaloneSetup(incidents, feishu)
            .setControllerAdvice(new ApiExceptionHandler())
            .setMessageConverters(
                new JacksonJsonHttpMessageConverter(mapper)
            )
            .addFilters(new RequestIdFilter(activeSettings, mapper))
            .build();
    }

    private Map<String, Object> read(MvcResult result)
        throws Exception {
        return codec.readMap(
            result.getResponse().getContentAsString(
                StandardCharsets.UTF_8
            )
        );
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> unsafeMap(Object value) {
        return (Map<String, Object>) value;
    }

    private Map<String, Object> eventPayload(
        String messageId,
        String eventId,
        String text
    ) {
        var senderId = new LinkedHashMap<String, Object>();
        senderId.put("open_id", USER_OPEN_ID);
        var sender = new LinkedHashMap<String, Object>();
        sender.put("sender_id", senderId);
        sender.put("sender_type", "user");
        var content = new LinkedHashMap<String, Object>();
        content.put("text", text);
        var message = new LinkedHashMap<String, Object>();
        message.put("message_id", messageId);
        message.put("chat_id", CHAT_ID);
        message.put("chat_type", "group");
        message.put("message_type", "text");
        message.put("content", codec.write(content));
        message.put(
            "mentions",
            List.of(
                Map.of(
                    "key",
                    "@_user_1",
                    "name",
                    "运维机器人",
                    "id",
                    Map.of("open_id", BOT_OPEN_ID)
                )
            )
        );
        message.put("root_id", null);
        message.put("parent_id", null);
        var event = new LinkedHashMap<String, Object>();
        event.put("sender", sender);
        event.put("message", message);
        var header = new LinkedHashMap<String, Object>();
        header.put("event_id", eventId);
        header.put("event_type", "im.message.receive_v1");
        header.put("token", VERIFICATION_TOKEN);
        var payload = new LinkedHashMap<String, Object>();
        payload.put("schema", "2.0");
        payload.put("header", header);
        payload.put("event", event);
        return payload;
    }

    private Map<String, Object> cardPayload(
        String incidentId,
        String approvalId,
        String decision,
        String eventId
    ) {
        var value = new LinkedHashMap<String, Object>();
        value.put("kind", "approval_card");
        value.put("decision", decision);
        value.put("incident_id", incidentId);
        value.put("approval_id", approvalId);
        value.put("approved_action", "service.restart");
        value.put(
            "approved_params_hash",
            ApprovalParamsHash.paramsHash(
                Map.of("service", "payments")
            )
        );
        var header = new LinkedHashMap<String, Object>();
        header.put("event_id", eventId);
        header.put("event_type", "card.action.trigger");
        header.put("token", VERIFICATION_TOKEN);
        var event = new LinkedHashMap<String, Object>();
        var operator = new LinkedHashMap<String, Object>();
        operator.put("open_id", USER_OPEN_ID);
        event.put("operator", operator);
        event.put(
            "context",
            Map.of(
                "chat_id",
                CHAT_ID,
                "open_message_id",
                "om_card_1"
            )
        );
        event.put("action", Map.of("value", value));
        var payload = new LinkedHashMap<String, Object>();
        payload.put("schema", "2.0");
        payload.put("header", header);
        payload.put("event", event);
        return payload;
    }

    private byte[] encryptEvent(Map<String, Object> payload)
        throws Exception {
        var plain = codec.write(payload)
            .getBytes(StandardCharsets.UTF_8);
        var key = MessageDigest.getInstance("SHA-256")
            .digest(ENCRYPT_KEY.getBytes(StandardCharsets.UTF_8));
        var iv = new byte[16];
        new SecureRandom().nextBytes(iv);
        var cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(
            Cipher.ENCRYPT_MODE,
            new SecretKeySpec(key, "AES"),
            new IvParameterSpec(iv)
        );
        var encrypted = cipher.doFinal(plain);
        var combined = new byte[16 + encrypted.length];
        System.arraycopy(iv, 0, combined, 0, 16);
        System.arraycopy(
            encrypted,
            0,
            combined,
            16,
            encrypted.length
        );
        var body = new LinkedHashMap<String, Object>();
        body.put(
            "encrypt",
            Base64.getEncoder().encodeToString(combined)
        );
        return codec.write(body).getBytes(StandardCharsets.UTF_8);
    }

    private static String signature(byte[] body)
        throws Exception {
        var digest = MessageDigest.getInstance("SHA-256");
        digest.update(
            ("1798020000nonce-1" + ENCRYPT_KEY)
                .getBytes(StandardCharsets.UTF_8)
        );
        digest.update(body);
        return HexFormat.of().formatHex(digest.digest());
    }

    private MvcResult postEventJson(Map<String, Object> payload)
        throws Exception {
        return mockMvc.perform(
            post("/api/v1/feishu/events")
                .contentType(MediaType.APPLICATION_JSON)
                .content(codec.write(payload))
        ).andReturn();
    }

    private MvcResult postEncryptedEvent(Map<String, Object> payload)
        throws Exception {
        var body = encryptEvent(payload);
        return postEncryptedRaw(body, signature(body));
    }

    private MvcResult postEncryptedRaw(byte[] body, String signature)
        throws Exception {
        var request = post("/api/v1/feishu/events")
            .contentType(MediaType.APPLICATION_JSON)
            .content(body);
        if (signature != null) {
            request.header("X-Lark-Request-Timestamp", "1798020000");
            request.header("X-Lark-Request-Nonce", "nonce-1");
            request.header("X-Lark-Signature", signature);
        }
        return mockMvc.perform(request).andReturn();
    }

    private String createIncident(String fingerprint)
        throws Exception {
        var body = new LinkedHashMap<String, Object>();
        body.put("source", "alertmanager");
        body.put("service", "payments");
        body.put("target", "node-1");
        body.put("severity", "high");
        body.put("fingerprint", fingerprint);
        body.put("alert", Map.of("alert_name", "HighErrorRate"));
        body.put("occurred_at", "2026-12-21T07:00:00Z");
        var result = mockMvc.perform(
            post("/api/v1/incidents")
                .header("Authorization", "Bearer " + TOKEN)
                .contentType(MediaType.APPLICATION_JSON)
                .content(codec.write(body))
        ).andReturn();
        assertThat(result.getResponse().getStatus()).isIn(200, 201);
        return String.valueOf(read(result).get("incident_id"));
    }

    private void transition(
        String incidentId,
        String target,
        Map<String, Object> extra
    ) throws Exception {
        var body = new LinkedHashMap<String, Object>();
        body.put("target_status", target);
        body.put("request_id", "req-" + target.toLowerCase());
        if (extra != null) {
            body.putAll(extra);
        }
        var result = mockMvc.perform(
            post("/api/v1/incidents/{id}/transition", incidentId)
                .header("Authorization", "Bearer " + TOKEN)
                .contentType(MediaType.APPLICATION_JSON)
                .content(codec.write(body))
        ).andReturn();
        assertThat(result.getResponse().getStatus())
            .withFailMessage(
                "transition failed status=%s body=%s",
                result.getResponse().getStatus(),
                result.getResponse().getContentAsString()
            )
            .isEqualTo(200);
    }

    private void awaitHuman(
        String incidentId,
        String approvalId
    ) throws Exception {
        transition(incidentId, "REMEDIATING", Map.of());
        transition(incidentId, "AI_ANALYZING", Map.of());
        transition(
            incidentId,
            "AWAITING_HUMAN",
            Map.of(
                "approval_id",
                approvalId,
                "proposed_action",
                "service.restart",
                "approved_params",
                Map.of("service", "payments")
            )
        );
    }

    @Test
    void handlesChallengeAndEncryptedIncidentCreationWithReplay()
        throws Exception {
        var challenge = new LinkedHashMap<String, Object>();
        challenge.put("type", "url_verification");
        challenge.put("challenge", "challenge-123");
        challenge.put("token", VERIFICATION_TOKEN);
        var ok = postEventJson(challenge);
        assertThat(ok.getResponse().getStatus()).isEqualTo(200);
        assertThat(read(ok)).containsEntry("challenge", "challenge-123");
        challenge.put("token", "wrong");
        var rejected = postEventJson(challenge);
        assertThat(rejected.getResponse().getStatus()).isEqualTo(403);
        assertThat(read(rejected)).containsEntry(
            "error",
            "FEISHU_EVENT_REJECTED"
        );

        var payload = eventPayload(
            "om_message_1",
            "evt_event_1",
            "@_user_1 检查 payments 服务并给出只读验证步骤"
        );
        var created = postEncryptedEvent(payload);
        assertThat(created.getResponse().getStatus()).isEqualTo(200);
        var result = read(created);
        assertThat(result)
            .containsEntry("ok", true)
            .containsEntry("replied", true)
            .containsEntry("duplicate", false);
        var incidentId = String.valueOf(result.get("incident_id"));
        assertThat(incidentId).startsWith("INC-");
        assertThat(replyClient.replies).hasSize(1);
        assertThat(replyClient.replies.getFirst()[0])
            .isEqualTo("om_message_1");
        assertThat(replyClient.replies.getFirst()[1])
            .contains("已创建 Incident " + incidentId)
            .contains(
                "https://aiops.example.invalid/dashboard/incidents/"
                    + incidentId
            )
            .contains("不代表批准");
        var incident = read(
            mockMvc.perform(
                get("/api/v1/incidents/{id}", incidentId)
                    .header("Authorization", "Bearer " + TOKEN)
            ).andReturn()
        );
        assertThat(incident)
            .containsEntry("source", "feishu")
            .containsEntry("service", "feishu-ops")
            .containsEntry("target", "lanshi-dev")
            .containsEntry("severity", "high")
            .containsEntry("status", "RECEIVED");
        @SuppressWarnings("unchecked")
        var alert = (Map<String, Object>) incident.get("alert");
        assertThat(alert)
            .containsEntry("alert_name", "FeishuOperatorRequest")
            .containsEntry("kind", "feishu_operator_request")
            .containsEntry(
                "description",
                "检查 payments 服务并给出只读验证步骤"
            )
            .containsEntry("feishu_chat_id", CHAT_ID)
            .containsEntry("feishu_message_id", "om_message_1")
            .containsEntry("feishu_sender_open_id", USER_OPEN_ID);

        var duplicate = postEncryptedEvent(payload);
        assertThat(duplicate.getResponse().getStatus()).isEqualTo(200);
        assertThat(read(duplicate))
            .containsEntry("ok", true)
            .containsEntry("duplicate", true)
            .containsEntry("incident_id", incidentId)
            .containsEntry("replied", false);
        assertThat(replyClient.replies).hasSize(1);

        var body = encryptEvent(payload);
        var badSignature = postEncryptedRaw(
            body,
            "0".repeat(64)
        );
        assertThat(badSignature.getResponse().getStatus()).isEqualTo(403);
        var missingSignature = postEncryptedRaw(body, null);
        assertThat(missingSignature.getResponse().getStatus()).isEqualTo(403);

        var unsignedChallenge = new LinkedHashMap<String, Object>();
        unsignedChallenge.put("type", "url_verification");
        unsignedChallenge.put("challenge", "challenge-unsigned");
        unsignedChallenge.put("token", VERIFICATION_TOKEN);
        var unsignedBody = encryptEvent(unsignedChallenge);
        var unsignedResult = postEncryptedRaw(unsignedBody, null);
        assertThat(unsignedResult.getResponse().getStatus()).isEqualTo(200);
        assertThat(read(unsignedResult)).containsEntry(
            "challenge",
            "challenge-unsigned"
        );

        replyClient.error = new RuntimeException("reply upstream down");
        var replyFailure = postEncryptedEvent(
            eventPayload(
                "om_reply_fail",
                "evt_reply_fail",
                "@_user_1 检查日志"
            )
        );
        assertThat(replyFailure.getResponse().getStatus()).isEqualTo(200);
        var replyFailureBody = read(replyFailure);
        assertThat(replyFailureBody)
            .containsEntry("ok", true)
            .containsEntry("replied", false)
            .containsKey("reply_error");
        assertThat(String.valueOf(replyFailureBody.get("incident_id")))
            .startsWith("INC-");
    }

    @Test
    void handlesGuidanceRejectionsAndThreadFollowups() throws Exception {
        var created = read(
            postEventJson(
                eventPayload(
                    "om_root_1",
                    "evt_root_1",
                    "@_user_1 检查 payments 服务"
                )
            )
        );
        var incidentId = String.valueOf(created.get("incident_id"));
        replyClient.replies.clear();
        var guidanceResult = postEncryptedEvent(
            eventPayload(
                "om_guidance_1",
                "evt_guidance_1",
                "@_user_1 " + incidentId + " 先只读检查最近日志"
            )
        );
        assertThat(guidanceResult.getResponse().getStatus()).isEqualTo(200);
        var guidance = read(guidanceResult);
        assertThat(guidance)
            .containsEntry("ok", true)
            .containsEntry("duplicate", false)
            .containsEntry("guidance", true)
            .containsEntry("incident_id", incidentId)
            .containsEntry("replied", true);
        var incident = read(
            mockMvc.perform(
                get("/api/v1/incidents/{id}", incidentId)
                    .header("Authorization", "Bearer " + TOKEN)
            ).andReturn()
        );
        assertThat(incident).containsEntry("status", "AI_ANALYZING");
        @SuppressWarnings("unchecked")
        var triageGuidance =
            (Map<String, Object>) incident.get("triage_guidance");
        assertThat(triageGuidance)
            .containsEntry("operator", "feishu:" + USER_OPEN_ID)
            .containsEntry(
                "request_id",
                "feishu-guidance:om_guidance_1"
            )
            .containsEntry("guidance", "先只读检查最近日志");
        var timeline = read(
            mockMvc.perform(
                get("/api/v1/incidents/{id}/timeline", incidentId)
                    .header("Authorization", "Bearer " + TOKEN)
            ).andReturn()
        );
        @SuppressWarnings("unchecked")
        var events = (List<Map<String, Object>>) timeline.get("events");
        assertThat(
            events.stream()
                .filter(item ->
                    "operator_guidance".equals(item.get("event_type"))
                )
                .count()
        ).isEqualTo(1);
        assertThat(replyClient.replies.getLast()[1]).contains(
            "替代当前待审批方案"
        );

        var duplicate = postEncryptedEvent(
            eventPayload(
                "om_guidance_1",
                "evt_guidance_1",
                "@_user_1 " + incidentId + " 先只读检查最近日志"
            )
        );
        assertThat(read(duplicate))
            .containsEntry("duplicate", true)
            .containsEntry("replied", false);
        assertThat(replyClient.replies).hasSize(1);

        var followupPayload = eventPayload(
            "om_follow_1",
            "evt_follow_1",
            "@_user_1 再检查磁盘空间"
        );
        unsafeMap(
            unsafeMap(followupPayload.get("event")).get("message")
        ).put("root_id", "om_root_1");
        var followup = postEncryptedEvent(followupPayload);
        assertThat(followup.getResponse().getStatus()).isEqualTo(200);
        assertThat(read(followup))
            .containsEntry("guidance", true)
            .containsEntry("incident_id", incidentId);

        var nestedPayload = eventPayload(
            "om_follow_2",
            "evt_follow_2",
            "@_user_1 补充查看网络"
        );
        unsafeMap(
            unsafeMap(nestedPayload.get("event")).get("message")
        ).put("parent_id", "om_follow_1");
        var nested = postEncryptedEvent(nestedPayload);
        assertThat(nested.getResponse().getStatus()).isEqualTo(200);
        assertThat(read(nested))
            .containsEntry("guidance", true)
            .containsEntry("incident_id", incidentId);

        var emptyGuidancePayload = eventPayload(
            "om_empty",
            "evt_empty",
            "@_user_1 " + incidentId
        );
        assertThat(read(postEncryptedEvent(emptyGuidancePayload)))
            .containsEntry("ignored", "empty_guidance");
        var unknownThreadPayload = eventPayload(
            "om_unknown",
            "evt_unknown",
            "@_user_1 检查"
        );
        unsafeMap(
            unsafeMap(unknownThreadPayload.get("event")).get("message")
        ).put("parent_id", "om_missing");
        assertThat(read(postEncryptedEvent(unknownThreadPayload)))
            .containsEntry("ignored", "unknown_thread_reply");
        var invalidRefPayload = eventPayload(
            "om_bad_id",
            "evt_bad_id",
            "@_user_1 INC-2026-NOPE 检查"
        );
        assertThat(read(postEncryptedEvent(invalidRefPayload)))
            .containsEntry("ignored", "invalid_incident_reference");

        var otherChatPayload = eventPayload(
            "om_cross_1",
            "evt_cross_1",
            "@_user_1 " + incidentId + " 检查"
        );
        unsafeMap(
            unsafeMap(otherChatPayload.get("event")).get("message")
        ).put("chat_id", "oc_other");
        assertThat(read(postEncryptedEvent(otherChatPayload)))
            .containsEntry("ignored", "chat_not_allowed");
    }

    @Test
    void handlesApprovalCardActionsAndLegacyCallbacks() throws Exception {
        var incidentId = createIncident("fp-card-approve");
        awaitHuman(incidentId, "apr-card-1");
        var approved = postEventJson(
            cardPayload(
                incidentId,
                "apr-card-1",
                "approve",
                "evt_card_1"
            )
        );
        assertThat(approved.getResponse().getStatus()).isEqualTo(200);
        var body = read(approved);
        assertThat(body)
            .containsEntry("accepted", true)
            .containsEntry("decision", "approve")
            .containsEntry("actor", "feishu:" + USER_OPEN_ID)
            .containsEntry("status", "REMEDIATING");
        var approvalAfter = read(
            mockMvc.perform(
                get(
                    "/api/v1/incidents/{id}/approvals",
                    incidentId
                ).header("Authorization", "Bearer " + TOKEN)
            ).andReturn()
        );
        @SuppressWarnings("unchecked")
        var approvals =
            (List<Map<String, Object>>) approvalAfter.get("approvals");
        assertThat(approvals.getFirst())
            .containsEntry("decision", "approved")
            .containsEntry(
                "approved_by",
                "feishu:" + USER_OPEN_ID
            );

        var rejectId = createIncident("fp-card-reject");
        awaitHuman(rejectId, "apr-card-2");
        var rejected = postEventJson(
            cardPayload(
                rejectId,
                "apr-card-2",
                "reject",
                "evt_card_2"
            )
        );
        assertThat(read(rejected))
            .containsEntry("accepted", true)
            .containsEntry("status", "ESCALATED");

        var deniedId = createIncident("fp-card-denied");
        awaitHuman(deniedId, "apr-card-3");
        var deniedPayload = cardPayload(
            deniedId,
            "apr-card-3",
            "approve",
            "evt_card_3"
        );
        unsafeMap(
            unsafeMap(deniedPayload.get("event")).get("operator")
        ).put("open_id", "ou_intruder");
        assertThat(read(postEventJson(deniedPayload)))
            .containsEntry("ignored", "sender_not_allowed");

        var legacyIncident = createIncident("fp-card-legacy");
        awaitHuman(legacyIncident, "apr-card-4");
        var value = new LinkedHashMap<String, Object>();
        value.put("kind", "approval_card");
        value.put("decision", "approve");
        value.put("incident_id", legacyIncident);
        value.put("approval_id", "apr-card-4");
        value.put("approved_action", "service.restart");
        value.put(
            "approved_params_hash",
            ApprovalParamsHash.paramsHash(
                Map.of("service", "payments")
            )
        );
        var legacy = new LinkedHashMap<String, Object>();
        legacy.put("open_id", USER_OPEN_ID);
        legacy.put("open_chat_id", CHAT_ID);
        legacy.put("token", VERIFICATION_TOKEN);
        legacy.put("action", Map.of("value", value));
        var legacyResult = postEventJson(legacy);
        assertThat(legacyResult.getResponse().getStatus()).isEqualTo(200);
        assertThat(read(legacyResult)).containsEntry("accepted", true);
        legacy.put("token", "wrong-token");
        assertThat(postEventJson(legacy).getResponse().getStatus())
            .isEqualTo(403);
    }

    @Test
    void threadBindingEndpointValidatesAuthChatAndIdempotency()
        throws Exception {
        var firstId = createIncident("fp-thread-1");
        var secondId = createIncident("fp-thread-2");
        var path = "/api/v1/incidents/" + firstId + "/feishu-thread";
        var payload = Map.of(
            "chat_id",
            CHAT_ID,
            "message_id",
            "om_card_out_1"
        );
        var created = mockMvc.perform(
            post(path)
                .header("Authorization", "Bearer " + TOKEN)
                .contentType(MediaType.APPLICATION_JSON)
                .content(codec.write(payload))
        ).andReturn();
        assertThat(created.getResponse().getStatus()).isEqualTo(200);
        assertThat(read(created))
            .containsEntry("incident_id", firstId)
            .containsEntry("chat_id", CHAT_ID)
            .containsEntry("message_id", "om_card_out_1")
            .containsEntry("duplicate", false)
            .containsEntry("idempotent", false);
        var repeated = mockMvc.perform(
            post(path)
                .header("Authorization", "Bearer " + TOKEN)
                .contentType(MediaType.APPLICATION_JSON)
                .content(codec.write(payload))
        ).andReturn();
        assertThat(read(repeated))
            .containsEntry("duplicate", true)
            .containsEntry("idempotent", true);
        var conflict = mockMvc.perform(
            post(
                "/api/v1/incidents/{id}/feishu-thread",
                secondId
            )
                .header("Authorization", "Bearer " + TOKEN)
                .contentType(MediaType.APPLICATION_JSON)
                .content(codec.write(payload))
        ).andReturn();
        assertThat(conflict.getResponse().getStatus()).isEqualTo(409);
        assertThat(read(conflict)).containsEntry("code", "CONFLICT");
        var wrongChat = mockMvc.perform(
            post(path)
                .header("Authorization", "Bearer " + TOKEN)
                .contentType(MediaType.APPLICATION_JSON)
                .content(
                    codec.write(
                        Map.of(
                            "chat_id",
                            "oc_other",
                            "message_id",
                            "om_wrong_chat"
                        )
                    )
                )
        ).andReturn();
        assertThat(wrongChat.getResponse().getStatus()).isEqualTo(403);
        var invalidMessage = mockMvc.perform(
            post(path)
                .header("Authorization", "Bearer " + TOKEN)
                .contentType(MediaType.APPLICATION_JSON)
                .content(
                    codec.write(
                        Map.of(
                            "chat_id",
                            CHAT_ID,
                            "message_id",
                            "om bad"
                        )
                    )
                )
        ).andReturn();
        assertThat(invalidMessage.getResponse().getStatus()).isEqualTo(422);

        var boundReply = eventPayload(
            "om_reply_to_card_1",
            "evt_reply_to_card_1",
            "@_user_1 继续只读排查"
        );
        unsafeMap(
            unsafeMap(boundReply.get("event")).get("message")
        ).put("root_id", "om_card_out_1");
        var replied = read(postEncryptedEvent(boundReply));
        assertThat(replied)
            .containsEntry("guidance", true)
            .containsEntry("incident_id", firstId);
    }
}
