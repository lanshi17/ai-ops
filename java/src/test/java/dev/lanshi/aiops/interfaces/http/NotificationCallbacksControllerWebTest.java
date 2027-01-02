package dev.lanshi.aiops.interfaces.http;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import dev.lanshi.aiops.application.identity.UserService;
import dev.lanshi.aiops.application.incident.IncidentService;
import dev.lanshi.aiops.application.jobs.JobService;
import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.integrations.ai.AiPolicyService;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import dev.lanshi.aiops.infrastructure.persistence.Database;
import dev.lanshi.aiops.infrastructure.persistence.IdentityRepository;
import dev.lanshi.aiops.infrastructure.persistence.IncidentRepository;
import dev.lanshi.aiops.infrastructure.security.ApprovalParamsHash;
import dev.lanshi.aiops.infrastructure.security.CallbackSigner;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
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

class NotificationCallbacksControllerWebTest {

    private static final String TOKEN = "test-api-token";
    private static final String CALLBACK_SECRET = "test-callback-secret";

    @TempDir
    Path tempDir;

    private Settings settings;
    private Database database;
    private JsonCodec codec;
    private JsonMapper mapper;
    private IncidentService incidentService;
    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        settings = Settings.fromEnv(
            Map.of(
                "AIOPS_DATABASE_URL",
                "sqlite:///" + tempDir.resolve("callbacks.db"),
                "AIOPS_API_TOKEN",
                TOKEN,
                "AIOPS_CALLBACK_SECRET",
                CALLBACK_SECRET
            )
        );
        database = Database.open(settings);
        database.initializeSchema(settings);
        mapper = JsonMapper.builder()
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .disable(DateTimeFeature.WRITE_DATES_AS_TIMESTAMPS)
            .build();
        codec = new JsonCodec(mapper);
        var repository = new IncidentRepository(database, codec);
        var jobService = new JobService(database, repository, settings);
        incidentService = new IncidentService(
            database,
            repository,
            settings,
            jobService,
            new AiPolicyService(settings)
        );
        var userService = new UserService(
            database,
            new IdentityRepository(database, codec)
        );
        mockMvc = baseMockMvc(
            settings,
            new IncidentsController(
                incidentService,
                new RequestAuthenticator(settings, userService)
            ),
            new IntegrationsController(settings, incidentService, codec)
        );
    }

    @AfterEach
    void tearDown() {
        database.close();
    }

    private MockMvc baseMockMvc(
        Settings activeSettings,
        IncidentsController incidentsController,
        IntegrationsController integrationsController
    ) {
        return MockMvcBuilders.standaloneSetup(
            incidentsController,
            integrationsController
        )
            .setControllerAdvice(new ApiExceptionHandler())
            .setMessageConverters(
                new JacksonJsonHttpMessageConverter(mapper)
            )
            .addFilters(new RequestIdFilter(activeSettings, mapper))
            .build();
    }

    private Map<String, Object> read(MvcResult result) throws Exception {
        return codec.readMap(
            result.getResponse().getContentAsString(
                StandardCharsets.UTF_8
            )
        );
    }

    private String createIncident(String fingerprint) throws Exception {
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
        String approvalId,
        Map<String, Object> extra
    ) throws Exception {
        transition(incidentId, "REMEDIATING", Map.of());
        transition(incidentId, "AI_ANALYZING", Map.of());
        var body = new LinkedHashMap<String, Object>();
        body.put("approval_id", approvalId);
        body.put("proposed_action", "service.restart");
        if (extra != null) {
            body.putAll(extra);
        }
        transition(incidentId, "AWAITING_HUMAN", body);
    }

    private void bindAction(
        String incidentId,
        String approvalId,
        String notificationActionId
    ) throws Exception {
        var result = mockMvc.perform(
            post("/api/v1/incidents/{id}/approval-actions", incidentId)
                .header("Authorization", "Bearer " + TOKEN)
                .contentType(MediaType.APPLICATION_JSON)
                .content(
                    codec.write(
                        Map.of(
                            "approval_id",
                            approvalId,
                            "notification_action_id",
                            notificationActionId
                        )
                    )
                )
        ).andReturn();
        assertThat(result.getResponse().getStatus()).isEqualTo(200);
    }

    private MvcResult signedPostRaw(
        byte[] raw,
        String timestamp,
        String signature
    ) throws Exception {
        var request = post("/api/v1/callbacks/notification-hub")
            .contentType(MediaType.APPLICATION_JSON)
            .content(raw);
        if (timestamp != null) {
            request.header("X-Notify-Timestamp", timestamp);
        }
        if (signature != null && !signature.isEmpty()) {
            request.header("X-Notify-Signature", signature);
        }
        return mockMvc.perform(request).andReturn();
    }

    private MvcResult signedPost(Map<String, Object> payload)
        throws Exception {
        var raw = codec.write(payload)
            .getBytes(StandardCharsets.UTF_8);
        var timestamp = String.valueOf(
            Instant.now().getEpochSecond()
        );
        var signature = "sha256="
            + CallbackSigner.signCallback(
                CALLBACK_SECRET,
                timestamp,
                raw
            );
        return signedPostRaw(raw, timestamp, signature);
    }

    private MvcResult signedDirect(Map<String, Object> payload)
        throws Exception {
        return signedPost(payload);
    }

    @Test
    void approvesOnceReplaysAndRejectsConflictingDecision() throws Exception {
        var incidentId = createIncident("fp-callback-approve");
        var extra = new LinkedHashMap<String, Object>();
        extra.put("approved_params", Map.of("service", "payments"));
        awaitHuman(incidentId, "apr-notify-1", extra);
        bindAction(incidentId, "apr-notify-1", "notify-action-1");
        var action = new LinkedHashMap<String, Object>();
        action.put("id", "notify-action-1");
        action.put("decision", "confirm");
        action.put("status", "confirmed");
        var callback = new LinkedHashMap<String, Object>();
        callback.put("event", "notify.action");
        callback.put("action", action);
        callback.put("timestamp", Instant.now().toString());
        var first = signedPost(callback);
        assertThat(first.getResponse().getStatus())
            .withFailMessage(
                "callback rejected body=%s",
                first.getResponse().getContentAsString()
            )
            .isEqualTo(200);
        var body = read(first);
        assertThat(body)
            .containsEntry("status", "REMEDIATING")
            .containsEntry("idempotent", false);
        @SuppressWarnings("unchecked")
        var approval = (Map<String, Object>) body.get("approval");
        assertThat(approval)
            .containsEntry("decision", "approved")
            .containsEntry(
                "approved_params_hash",
                ApprovalParamsHash.paramsHash(
                    Map.of("service", "payments")
                )
            );
        @SuppressWarnings("unchecked")
        var workflow = (Map<String, Object>) body.get(
            "recovery_workflow"
        );
        assertThat(workflow).containsEntry("triggered", false);
        @SuppressWarnings("unchecked")
        var job = (Map<String, Object>) body.get("job");
        assertThat(job)
            .containsEntry("action", "service.restart")
            .containsEntry("status", "QUEUED")
            .containsEntry("source", "approval");

        var replay = signedPost(callback);
        assertThat(replay.getResponse().getStatus()).isEqualTo(200);
        assertThat(read(replay)).containsEntry("idempotent", true);

        var conflicting = new LinkedHashMap<>(callback);
        var cancelledAction = new LinkedHashMap<>(action);
        cancelledAction.put("status", "cancelled");
        cancelledAction.put("decision", "cancel");
        conflicting.put("action", cancelledAction);
        var conflict = signedPost(conflicting);
        assertThat(conflict.getResponse().getStatus()).isEqualTo(409);
        assertThat(read(conflict))
            .containsEntry("code", "ACTION_ALREADY_DECIDED");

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
                    "approval_approved".equals(item.get("event_type"))
                )
                .count()
        ).isEqualTo(1);
        assertThat(
            events.stream()
                .filter(item ->
                    "recovery_workflow_requested".equals(
                        item.get("event_type")
                    )
                )
                .count()
        ).isEqualTo(1);
    }

    @Test
    void verifiesSignatureTimestampConfigurationAndJson() throws Exception {
        var payload = Map.<String, Object>of(
            "event",
            "notify.action",
            "action",
            Map.of("id", "notify-sig-1", "decision", "confirm")
        );
        var raw = codec.write(payload)
            .getBytes(StandardCharsets.UTF_8);
        var now = String.valueOf(Instant.now().getEpochSecond());
        var wrong = signedPostRaw(
            raw,
            now,
            "sha256=" + "0".repeat(64)
        );
        assertThat(wrong.getResponse().getStatus()).isEqualTo(401);
        assertThat(read(wrong))
            .containsEntry("code", "CALLBACK_SIGNATURE_INVALID");
        var oldTs = String.valueOf(
            Instant.now().getEpochSecond() - 3600
        );
        var old = signedPostRaw(
            raw,
            oldTs,
            "sha256="
                + CallbackSigner.signCallback(
                    CALLBACK_SECRET,
                    oldTs,
                    raw
                )
        );
        assertThat(old.getResponse().getStatus()).isEqualTo(401);
        assertThat(read(old))
            .containsEntry("code", "CALLBACK_TIMESTAMP_INVALID");
        var missing = signedPostRaw(raw, now, null);
        assertThat(missing.getResponse().getStatus()).isEqualTo(401);
        assertThat(read(missing))
            .containsEntry("code", "CALLBACK_SIGNATURE_INVALID");
        var invalidRaw = "not-json".getBytes(StandardCharsets.UTF_8);
        var invalid = signedPostRaw(
            invalidRaw,
            now,
            "sha256="
                + CallbackSigner.signCallback(
                    CALLBACK_SECRET,
                    now,
                    invalidRaw
                )
        );
        assertThat(invalid.getResponse().getStatus()).isEqualTo(400);
        assertThat(read(invalid)).containsEntry("code", "BAD_REQUEST");

        var noSecretSettings = Settings.fromEnv(
            Map.of(
                "AIOPS_DATABASE_URL",
                "sqlite:///" + tempDir.resolve("callbacks-no-secret.db"),
                "AIOPS_API_TOKEN",
                TOKEN
            )
        );
        var userService = new UserService(
            database,
            new IdentityRepository(database, codec)
        );
        var noSecretMvc = baseMockMvc(
            noSecretSettings,
            new IncidentsController(
                incidentService,
                new RequestAuthenticator(noSecretSettings, userService)
            ),
            new IntegrationsController(
                noSecretSettings,
                incidentService,
                codec
            )
        );
        var noSecretResult = noSecretMvc.perform(
            post("/api/v1/callbacks/notification-hub")
                .contentType(MediaType.APPLICATION_JSON)
                .content(raw)
        ).andReturn();
        assertThat(noSecretResult.getResponse().getStatus())
            .isEqualTo(503);
        assertThat(read(noSecretResult))
            .containsEntry("code", "CALLBACK_NOT_CONFIGURED");
    }

    @Test
    void enforcesBindingsExpiryTakeoverCloseAndUnknownAction()
        throws Exception {
        var unknown = signedPost(
            Map.of(
                "event",
                "notify.action",
                "action",
                Map.of("id", "notify-unknown", "decision", "confirm")
            )
        );
        assertThat(unknown.getResponse().getStatus()).isEqualTo(404);
        assertThat(read(unknown))
            .containsEntry("code", "UNKNOWN_ACTION_ID");

        var unboundId = createIncident("fp-callback-unbound");
        awaitHuman(unboundId, "apr-unbound-1", null);
        bindAction(unboundId, "apr-unbound-1", "notify-unbound-1");
        var unbound = signedPost(
            Map.of(
                "event",
                "notify.action",
                "action",
                Map.of("id", "notify-unbound-1", "decision", "confirm")
            )
        );
        assertThat(unbound.getResponse().getStatus()).isEqualTo(409);
        assertThat(read(unbound))
            .containsEntry("code", "APPROVAL_BINDING_MISMATCH");
        assertThat(
            read(
                mockMvc.perform(
                    get(
                        "/api/v1/incidents/{id}",
                        unboundId
                    ).header("Authorization", "Bearer " + TOKEN)
                ).andReturn()
            )
        ).containsEntry("status", "AWAITING_HUMAN");

        var boundId = createIncident("fp-callback-bound");
        var boundExtra = new LinkedHashMap<String, Object>();
        boundExtra.put(
            "approved_params",
            Map.of("service", "payments")
        );
        awaitHuman(boundId, "apr-bound-1", boundExtra);
        bindAction(boundId, "apr-bound-1", "notify-bound-1");
        var mismatch = new LinkedHashMap<String, Object>();
        mismatch.put("incident_id", boundId);
        mismatch.put("action_id", "apr-bound-1");
        mismatch.put("decision", "approve");
        mismatch.put("approved_action", "service.restart");
        mismatch.put(
            "approved_params_hash",
            ApprovalParamsHash.paramsHash(
                Map.of("service", "wrong")
            )
        );
        mismatch.put("operator", "human-1");
        mismatch.put("occurred_at", "2026-12-21T07:10:00Z");
        var mismatchResult = signedDirect(mismatch);
        assertThat(mismatchResult.getResponse().getStatus())
            .isEqualTo(409);
        assertThat(read(mismatchResult))
            .containsEntry("code", "APPROVAL_BINDING_MISMATCH");

        var unsupported = new LinkedHashMap<>(mismatch);
        unsupported.put("decision", "delete_everything");
        var unsupportedResult = signedDirect(unsupported);
        assertThat(unsupportedResult.getResponse().getStatus())
            .isEqualTo(400);
        assertThat(read(unsupportedResult))
            .containsEntry("code", "UNSUPPORTED_DECISION");

        var takeoverId = createIncident("fp-callback-takeover");
        awaitHuman(takeoverId, "apr-takeover", boundExtra);
        bindAction(takeoverId, "apr-takeover", "notify-takeover");
        var takeover = new LinkedHashMap<String, Object>();
        takeover.put("incident_id", takeoverId);
        takeover.put("action_id", "apr-takeover");
        takeover.put("decision", "takeover");
        takeover.put("approved_action", "service.restart");
        takeover.put(
            "approved_params_hash",
            ApprovalParamsHash.paramsHash(
                Map.of("service", "payments")
            )
        );
        takeover.put("operator", "human-takeover");
        takeover.put("occurred_at", "2026-12-21T07:10:00Z");
        var takeoverResult = signedDirect(takeover);
        assertThat(takeoverResult.getResponse().getStatus())
            .isEqualTo(200);
        var takeoverBody = read(takeoverResult);
        assertThat(takeoverBody)
            .containsEntry("status", "AWAITING_HUMAN")
            .containsEntry("decision", "takeover");
        @SuppressWarnings("unchecked")
        var takeoverApproval =
            (Map<String, Object>) takeoverBody.get("approval");
        assertThat(takeoverApproval)
            .containsEntry("decision", "takeover")
            .containsEntry("approved_by", "human-takeover");
        var takeoverTimeline = read(
            mockMvc.perform(
                get(
                    "/api/v1/incidents/{id}/timeline",
                    takeoverId
                ).header("Authorization", "Bearer " + TOKEN)
            ).andReturn()
        );
        @SuppressWarnings("unchecked")
        var takeoverEvents =
            (List<Map<String, Object>>) takeoverTimeline.get("events");
        assertThat(takeoverEvents)
            .extracting(item -> item.get("event_type"))
            .contains("human_takeover");

        var closeId = createIncident("fp-callback-close");
        awaitHuman(closeId, "apr-close", boundExtra);
        bindAction(closeId, "apr-close", "notify-close");
        var close = new LinkedHashMap<String, Object>();
        close.put("incident_id", closeId);
        close.put("action_id", "apr-close");
        close.put("decision", "close");
        close.put("approved_action", "service.restart");
        close.put(
            "approved_params_hash",
            ApprovalParamsHash.paramsHash(
                Map.of("service", "payments")
            )
        );
        close.put("operator", "human-closer");
        close.put("occurred_at", "2026-12-21T07:10:00Z");
        var closed = signedDirect(close);
        assertThat(closed.getResponse().getStatus()).isEqualTo(200);
        var closedBody = read(closed);
        assertThat(closedBody).containsEntry("status", "CLOSED");
        @SuppressWarnings("unchecked")
        var resolution =
            (Map<String, Object>) closedBody.get("resolution");
        assertThat(resolution)
            .containsEntry("manual_close", true)
            .containsEntry("operator", "human-closer");
        assertThat(read(signedDirect(close)))
            .containsEntry("idempotent", true);

        var expiryId = createIncident("fp-callback-expire");
        var expiryExtra = new LinkedHashMap<>(boundExtra);
        expiryExtra.put(
            "approval_expires_at",
            dev.lanshi.aiops.domain.time.Timestamps.isoformatZ(
                Instant.now().plusMillis(80)
            )
        );
        awaitHuman(expiryId, "apr-expire", expiryExtra);
        bindAction(expiryId, "apr-expire", "notify-expire");
        Thread.sleep(100);
        var expired = signedPost(
            Map.of(
                "event",
                "notify.action",
                "action",
                Map.of("id", "notify-expire", "decision", "confirm")
            )
        );
        assertThat(expired.getResponse().getStatus()).isEqualTo(409);
        assertThat(read(expired))
            .containsEntry("code", "APPROVAL_EXPIRED");
        var expiryTimeline = read(
            mockMvc.perform(
                get(
                    "/api/v1/incidents/{id}/timeline",
                    expiryId
                ).header("Authorization", "Bearer " + TOKEN)
            ).andReturn()
        );
        @SuppressWarnings("unchecked")
        var expiryEvents =
            (List<Map<String, Object>>) expiryTimeline.get("events");
        assertThat(expiryEvents)
            .extracting(item -> item.get("event_type"))
            .contains("approval_expired");
    }
}
