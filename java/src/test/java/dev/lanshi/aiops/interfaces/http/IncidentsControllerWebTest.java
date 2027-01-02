package dev.lanshi.aiops.interfaces.http;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import dev.lanshi.aiops.application.incident.IncidentService;
import dev.lanshi.aiops.application.jobs.JobService;
import dev.lanshi.aiops.infrastructure.integrations.ai.AiPolicyService;
import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import dev.lanshi.aiops.infrastructure.persistence.Database;
import dev.lanshi.aiops.infrastructure.persistence.IdentityRepository;
import dev.lanshi.aiops.infrastructure.persistence.IncidentRepository;
import dev.lanshi.aiops.application.identity.UserService;
import dev.lanshi.aiops.domain.time.Timestamps;
import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.cfg.DateTimeFeature;
import tools.jackson.databind.json.JsonMapper;

class IncidentsControllerWebTest {

    private static final String TOKEN = "test-api-token";

    @TempDir
    Path tempDir;

    private Settings settings;
    private Database database;
    private JsonCodec codec;
    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        settings = Settings.fromEnv(Map.of(
            "AIOPS_DATABASE_URL",
            "sqlite:///" + tempDir.resolve("incidents.db"),
            "AIOPS_API_TOKEN",
            TOKEN
        ));
        database = Database.open(settings);
        database.initializeSchema(settings);
        var mapper = JsonMapper.builder()
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .disable(DateTimeFeature.WRITE_DATES_AS_TIMESTAMPS)
            .build();
        codec = new JsonCodec(mapper);
        var repository = new IncidentRepository(database, codec);
        var jobService = new JobService(database, repository, settings);
        var service = new IncidentService(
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
        mockMvc = MockMvcBuilders.standaloneSetup(
            new IncidentsController(
                service,
                new RequestAuthenticator(settings, userService)
            )
        )
            .setControllerAdvice(new ApiExceptionHandler())
            .setMessageConverters(
                new org.springframework.http.converter.json.JacksonJsonHttpMessageConverter(
                    mapper
                )
            )
            .addFilters(new RequestIdFilter(settings, mapper))
            .build();
    }

    @AfterEach
    void tearDown() {
        database.close();
    }

    private Map<String, Object> read(MvcResult result) throws Exception {
        return codec.readMap(
            result.getResponse().getContentAsString(java.nio.charset.StandardCharsets.UTF_8)
        );
    }

    private Map<String, Object> createIncident(String fingerprint) throws Exception {
        return createIncident(fingerprint, "{\"alert_name\":\"HighErrorRate\"}");
    }

    private Map<String, Object> createIncident(
        String fingerprint,
        String alertJson
    ) throws Exception {
        var body = """
            {
              "source": "alertmanager",
              "service": "payments",
              "target": "node-1",
              "severity": "high",
              "fingerprint": "%s",
              "alert": %s,
              "occurred_at": "2026-12-21T07:00:00Z"
            }
            """.formatted(fingerprint, alertJson);
        var result = mockMvc.perform(post("/api/v1/incidents")
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content(body))
            .andReturn();
        assertThat(result.getResponse().getStatus())
            .withFailMessage(
                "unexpected status %s body=%s",
                result.getResponse().getStatus(),
                result.getResponse().getContentAsString()
            )
            .isIn(200, 201);
        return read(result);
    }

    @Test
    void healthAndAuthMatchPythonContract() throws Exception {
        mockMvc.perform(get("/api/v1/incidents"))
            .andExpect(status().isUnauthorized())
            .andExpect(header().string("WWW-Authenticate", "Bearer"))
            .andExpect(jsonPath("$.code").value("UNAUTHENTICATED"));
        mockMvc.perform(get("/api/v1/incidents")
            .header("Authorization", "Bearer wrong"))
            .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/v1/incidents")
            .header("X-API-Key", TOKEN))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.total").value(0))
            .andExpect(jsonPath("$.items").isArray());
    }

    @Test
    void createAndDuplicateFingerprintDedupWithTimeline() throws Exception {
        var created = createIncident("fp-payments-1");
        assertThat((String) created.get("incident_id")).startsWith("INC-");
        assertThat(created.get("status")).isEqualTo("RECEIVED");
        assertThat(created.get("duplicate")).isEqualTo(false);
        assertThat(created.get("duplicate_count")).isEqualTo(0);
        assertThat(created.get("dedup_count")).isEqualTo(0);
        assertThat(created.get("dsh_pi_permission_mode")).isEqualTo("workspace-write");
        assertThat((String) created.get("occurred_at"))
            .isEqualTo("2026-12-21T07:00:00.000000Z");

        var duplicate = createIncident("fp-payments-1");
        assertThat(duplicate.get("incident_id")).isEqualTo(created.get("incident_id"));
        assertThat(duplicate.get("duplicate")).isEqualTo(true);
        assertThat(duplicate.get("duplicate_count")).isEqualTo(1);
        assertThat(duplicate.get("dedup_count")).isEqualTo(1);

        var different = createIncident("fp-payments-2");
        assertThat(different.get("incident_id")).isNotEqualTo(created.get("incident_id"));

        var timeline = read(mockMvc.perform(get(
            "/api/v1/incidents/{id}/timeline",
            created.get("incident_id")
        ).header("Authorization", "Bearer " + TOKEN))
            .andExpect(status().isOk())
            .andReturn());
        var events = (java.util.List<?>) timeline.get("events");
        assertThat(events).hasSize(2);
        assertThat(((Map<?, ?>) events.get(0)).get("event_type"))
            .isEqualTo("incident_created");
        assertThat(((Map<?, ?>) events.get(1)).get("event_type"))
            .isEqualTo("duplicate_received");
        assertThat(((Map<?, Map<?, ?>>) events.get(1)).get("output")
            .get("dangerous_action_executed")).isEqualTo(false);
    }

    @Test
    void validationErrorsReturn422WithDetails() throws Exception {
        mockMvc.perform(post("/api/v1/incidents")
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"source":"alertmanager","service":"svc","target":"host",
                 "severity":"high","fingerprint":"fp","status":"CLOSED","extra":true}
                """))
            .andExpect(status().isUnprocessableContent())
            .andExpect(jsonPath("$.code").value("VALIDATION_ERROR"))
            .andExpect(jsonPath("$.request_id").isNotEmpty())
            .andExpect(jsonPath("$.details.errors[0].path").isNotEmpty());

        mockMvc.perform(post("/api/v1/incidents")
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"source":"1bad","service":"svc","target":"host",
                 "severity":"high","fingerprint":"fp"}
                """))
            .andExpect(status().isUnprocessableContent())
            .andExpect(jsonPath("$.code").value("VALIDATION_ERROR"))
            .andExpect(jsonPath("$.details.errors[0].path").value("source"))
            .andExpect(jsonPath("$.details.errors[0].reason").value(
                "source must match ^[a-z][a-z0-9_.-]{0,63}$"
            ));

        mockMvc.perform(get("/api/v1/incidents/INC-missing")
            .header("Authorization", "Bearer " + TOKEN))
            .andExpect(status().isNotFound())
            .andExpect(jsonPath("$.code").value("INCIDENT_NOT_FOUND"));
    }

    @Test
    void listFiltersAndPagination() throws Exception {
        createIncident("fp-list-1");
        createIncident("fp-list-2");
        mockMvc.perform(get("/api/v1/incidents")
            .param("service", "payments")
            .param("severity", "high")
            .param("status", "received")
            .param("source", "ALERTMANAGER")
            .param("limit", "1")
            .param("offset", "0")
            .header("Authorization", "Bearer " + TOKEN))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.total").value(2))
            .andExpect(jsonPath("$.limit").value(1))
            .andExpect(jsonPath("$.offset").value(0))
            .andExpect(jsonPath("$.items.length()").value(1))
            .andExpect(jsonPath("$.incidents.length()").value(1));
        mockMvc.perform(get("/api/v1/incidents")
            .param("limit", "500")
            .header("Authorization", "Bearer " + TOKEN))
            .andExpect(status().isUnprocessableContent())
            .andExpect(jsonPath("$.code").value("VALIDATION_ERROR"));
        mockMvc.perform(get("/api/v1/incidents")
            .param("from", "2020-01-01T00:00:00Z")
            .param("to", "2030-01-01T00:00:00Z")
            .header("Authorization", "Bearer " + TOKEN))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.total").value(2));
    }

    @Test
    void ackIdempotencyConflictAndResolveEvidenceFlow() throws Exception {
        var incidentId = (String) createIncident("fp-ack-resolve").get("incident_id");
        var ackBody = "{\"request_id\":\"ack-1\",\"operator\":\"oncall-a\",\"note\":\"looking\"}";
        mockMvc.perform(post("/api/v1/incidents/{id}/ack", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content(ackBody))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.acknowledged").value(true))
            .andExpect(jsonPath("$.idempotent").value(false));
        mockMvc.perform(post("/api/v1/incidents/{id}/ack", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content(ackBody))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.idempotent").value(true));
        mockMvc.perform(post("/api/v1/incidents/{id}/ack", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"request_id\":\"ack-1\",\"operator\":\"oncall-a\",\"note\":\"different\"}"))
            .andExpect(status().isConflict())
            .andExpect(jsonPath("$.code").value("IDEMPOTENCY_CONFLICT"));

        mockMvc.perform(post("/api/v1/incidents/{id}/resolve", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"request_id\":\"res-0\",\"operator\":\"oncall-a\"}"))
            .andExpect(status().isBadRequest())
            .andExpect(jsonPath("$.code").value("RESOLUTION_EVIDENCE_REQUIRED"));
        mockMvc.perform(post("/api/v1/incidents/{id}/resolve", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"request_id":"res-fail","operator":"oncall-a",
                 "health_check":{"success":false}}
                """))
            .andExpect(status().isConflict())
            .andExpect(jsonPath("$.code").value("HEALTH_CHECK_FAILED"));
        mockMvc.perform(get("/api/v1/incidents/{id}", incidentId)
            .header("Authorization", "Bearer " + TOKEN))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("RECEIVED"))
            .andExpect(jsonPath("$.closed_at").doesNotExist());

        var manual = """
            {"request_id":"res-manual","operator":"oncall-a",
             "resolution":"manual takeover resolved","manual_close":true}
            """;
        mockMvc.perform(post("/api/v1/incidents/{id}/resolve", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content(manual))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("CLOSED"))
            .andExpect(jsonPath("$.idempotent").value(false))
            .andExpect(jsonPath("$.closed_at").isNotEmpty());
        mockMvc.perform(post("/api/v1/incidents/{id}/resolve", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content(manual))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.idempotent").value(true));
        mockMvc.perform(post("/api/v1/incidents/{id}/resolve", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"request_id":"res-manual-2","operator":"oncall-a",
                 "resolution":"again","manual_close":true}
                """))
            .andExpect(status().isConflict())
            .andExpect(jsonPath("$.code").value("INCIDENT_ALREADY_CLOSED"));
        mockMvc.perform(post("/api/v1/incidents/{id}/ack", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"request_id\":\"ack-closed\",\"operator\":\"oncall-a\"}"))
            .andExpect(status().isConflict())
            .andExpect(jsonPath("$.code").value("INCIDENT_ALREADY_CLOSED"));
        mockMvc.perform(post("/api/v1/incidents/{id}/ack", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"request_id\":\"ack-blank\",\"operator\":\"   \"}"))
            .andExpect(status().isUnprocessableContent())
            .andExpect(jsonPath("$.code").value("VALIDATION_ERROR"));
    }

    @Test
    void resolveHealthAliasesAndManualOverride() throws Exception {
        for (var entry : Map.of(
            "fp-h1",
            "{\"healthy\":true,\"state\":\"active\"}",
            "fp-h2",
            "{\"result\":{\"health_check\":{\"healthy\":true}}}",
            "fp-h3",
            "\"active\""
        ).entrySet()) {
            var id = (String) createIncident(entry.getKey()).get("incident_id");
            mockMvc.perform(post("/api/v1/incidents/{id}/resolve", id)
                .header("Authorization", "Bearer " + TOKEN)
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                    {"request_id":"resolve-%s","operator":"oncall-health",
                     "health_check":%s}
                    """.formatted(entry.getKey(), entry.getValue())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("CLOSED"));
        }
        var overrideId = (String) createIncident("fp-override").get("incident_id");
        mockMvc.perform(post("/api/v1/incidents/{id}/resolve", overrideId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"request_id":"resolve-override","operator":"oncall-health",
                 "health_check":{"healthy":false},"manual_close":true,
                 "note":"operator confirmed manually"}
                """))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("CLOSED"))
            .andExpect(jsonPath("$.resolution.manual_close").value(true));
        var timeline = read(mockMvc.perform(get(
            "/api/v1/incidents/{id}/timeline",
            overrideId
        ).header("Authorization", "Bearer " + TOKEN)).andReturn());
        var events = (java.util.List<Map<String, Object>>) timeline.get("events");
        assertThat(events).anyMatch(event ->
            "health_check_failed".equals(event.get("event_type"))
                && Boolean.TRUE.equals(
                    ((Map<String, Object>) event.get("output"))
                        .get("manual_close_override")
                )
        );
    }

    @Test
    void transitionValidationAndApprovalBinding() throws Exception {
        var incidentId = (String) createIncident("fp-transition").get("incident_id");
        mockMvc.perform(post("/api/v1/incidents/{id}/transition", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"target_status\":\"VERIFYING\",\"request_id\":\"bad\"}"))
            .andExpect(status().isConflict())
            .andExpect(jsonPath("$.code").value("INVALID_STATE_TRANSITION"));
        mockMvc.perform(post("/api/v1/incidents/{id}/transition", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"target_status\":\"CLOSED\",\"request_id\":\"bad-close\"}"))
            .andExpect(status().isBadRequest())
            .andExpect(jsonPath("$.code").value("BAD_REQUEST"));
        mockMvc.perform(post("/api/v1/incidents/{id}/transition", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"target_status\":\"REMEDIATING\",\"request_id\":\"t-rem\"}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("REMEDIATING"));
        mockMvc.perform(post("/api/v1/incidents/{id}/transition", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"target_status\":\"AI_ANALYZING\",\"request_id\":\"t-ai\"}"))
            .andExpect(status().isOk());
        mockMvc.perform(post("/api/v1/incidents/{id}/transition", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"target_status":"AWAITING_HUMAN","approval_id":"apr-reject-1",
                 "proposed_action":"service.restart",
                 "approved_params":{"service":"payments"},
                 "approved_params_hash":"sha256:%s"}
                """.formatted("1".repeat(64))))
            .andExpect(status().isConflict())
            .andExpect(jsonPath("$.code").value("APPROVAL_BINDING_MISMATCH"));

        var awaitBody = """
            {"target_status":"AWAITING_HUMAN","approval_id":"apr-reject-1",
             "proposed_action":"service.restart",
             "approved_params":{"service":"payments"}}
            """;
        mockMvc.perform(post("/api/v1/incidents/{id}/transition", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content(awaitBody))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("AWAITING_HUMAN"))
            .andExpect(jsonPath("$.approval.approval_id").value("apr-reject-1"))
            .andExpect(jsonPath("$.approval.approved_params_hash").value(
                "sha256:ea7cb2c8249e1a92a8a7650e60d6f0289b5d077a28e0f905f9f6f1e13c6c7b45"
            ));
        mockMvc.perform(get("/api/v1/incidents/{id}/approvals", incidentId)
            .header("Authorization", "Bearer " + TOKEN))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.total").value(1))
            .andExpect(jsonPath("$.approvals[0].decision").value("pending"));
        mockMvc.perform(post("/api/v1/incidents/{id}/approval-actions", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"approval_id":"apr-reject-1","notification_action_id":"notify-a-1"}
                """))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.bound").value(true));
        mockMvc.perform(post("/api/v1/incidents/{id}/approval-actions", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"approval_id":"apr-reject-1","notification_action_id":"notify-a-1"}
                """))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.idempotent").value(true));
        mockMvc.perform(post("/api/v1/incidents/{id}/transition", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"target_status":"REMEDIATING","approval_id":"apr-reject-1"}
                """))
            .andExpect(status().isConflict())
            .andExpect(jsonPath("$.code").value("APPROVAL_BINDING_MISMATCH"));
    }

    @Test
    void activeMaintenanceWindowSuppressesNewIncidents() throws Exception {
        var now = Instant.now();
        var startsAt = Timestamps.isoformatZ(now.minus(1, ChronoUnit.HOURS));
        var endsAt = Timestamps.isoformatZ(now.plus(1, ChronoUnit.HOURS));
        database.jdbc().update(
            "INSERT INTO maintenance_windows (window_id, name, service, starts_at, ends_at, created_by, active, created_at) "
                + "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            "win-1",
            "payments maintenance",
            "payments",
            startsAt,
            endsAt,
            "oncall",
            true,
            startsAt
        );
        var created = createIncident("fp-suppressed", "{\"alert_name\":\"HighErrorRate\"}");
        assertThat(created.get("status")).isEqualTo("SUPPRESSED");
        assertThat(created.get("suppressed")).isEqualTo(true);
        assertThat(((Map<?, ?>) created.get("maintenance_window")).get("window_id"))
            .isEqualTo("win-1");
    }

    @Test
    void deterministicRemediationAndHealthCheckFlow() throws Exception {
        var incidentId = (String) createIncident("fp-remediation").get("incident_id");
        mockMvc.perform(post("/api/v1/incidents/{id}/transition", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"target_status\":\"REMEDIATING\",\"request_id\":\"t-rem\"}"))
            .andExpect(status().isOk());
        mockMvc.perform(post("/api/v1/incidents/{id}/execution", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"request_id":"exec-1","action":"service.restart","target":"node-1",
                 "success":true,"exit_code":0,"result":{"restarted":true},"duration_ms":12}
                """))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("VERIFYING"))
            .andExpect(jsonPath("$.event.event_type").value("action_executed"))
            .andExpect(jsonPath("$.transition_event.event_type").value("status_transition"));
        mockMvc.perform(post("/api/v1/incidents/{id}/execution", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"request_id":"exec-1","action":"service.restart","target":"node-1",
                 "success":true,"exit_code":0,"result":{"restarted":true},"duration_ms":12}
                """))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.idempotent").value(true));
        mockMvc.perform(post("/api/v1/incidents/{id}/health-check", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"request_id":"health-1","action":"service.status",
                 "success":true,"result":{"healthy":true}}
                """))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("CLOSED"))
            .andExpect(jsonPath("$.resolution.manual_close").value(false))
            .andExpect(jsonPath("$.closed_at").isNotEmpty());

        var timeline = read(mockMvc.perform(get(
            "/api/v1/incidents/{id}/timeline",
            incidentId
        ).header("Authorization", "Bearer " + TOKEN)).andReturn());
        var events = (java.util.List<Map<String, Object>>) timeline.get("events");
        var types = events.stream().map(event -> event.get("event_type")).toList();
        assertThat(types).contains(
            "incident_created",
            "action_executed",
            "health_check_reported",
            "incident_resolved"
        );
        assertThat(events).allMatch(event ->
            incidentId.equals(event.get("incident_id")) && event.get("created_at") != null
        );

        var failedId = (String) createIncident("fp-health-fail").get("incident_id");
        mockMvc.perform(post("/api/v1/incidents/{id}/transition", failedId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"target_status\":\"REMEDIATING\"}"))
            .andExpect(status().isOk());
        mockMvc.perform(post("/api/v1/incidents/{id}/execution", failedId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"request_id":"exec-fail","action":"service.restart","target":"node-1",
                 "success":false,"result":{}}
                """))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("AI_ANALYZING"));
        var healthFailId = (String) createIncident("fp-health-fail-2").get("incident_id");
        mockMvc.perform(post("/api/v1/incidents/{id}/transition", healthFailId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"target_status\":\"REMEDIATING\"}"))
            .andExpect(status().isOk());
        mockMvc.perform(post("/api/v1/incidents/{id}/execution", healthFailId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"request_id":"exec-ok","action":"service.restart","target":"node-1",
                 "success":true,"result":{}}
                """))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("VERIFYING"));
        mockMvc.perform(post("/api/v1/incidents/{id}/health-check", healthFailId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"request_id":"health-fail","action":"service.status",
                 "success":false,"result":{}}
                """))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("AI_ANALYZING"));
        mockMvc.perform(post("/api/v1/incidents/{id}/execution", healthFailId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"request_id":"exec-too-early","action":"service.restart",
                 "target":"node-1","success":true}
                """))
            .andExpect(status().isConflict())
            .andExpect(jsonPath("$.code").value("INVALID_STATE_TRANSITION"));
    }

    @Test
    void approveRejectExpiryAndApprovalJobFlow() throws Exception {
        var incidentId = (String) createIncident("fp-approve").get("incident_id");
        transitionOk(incidentId, "REMEDIATING", "a-rem");
        mockMvc.perform(post("/api/v1/incidents/{id}/execution", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"request_id":"a-exec-fail","action":"service.restart",
                 "target":"node-1","success":false,"result":{}}
                """))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("AI_ANALYZING"));
        mockMvc.perform(post("/api/v1/incidents/{id}/transition", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"target_status":"AWAITING_HUMAN","approval_id":"apr-approve-1",
                 "proposed_action":"service.restart",
                 "approved_params":{"service":"payments"},"request_id":"a-await"}
                """))
            .andExpect(status().isOk());
        var goodHash = "sha256:ea7cb2c8249e1a92a8a7650e60d6f0289b5d077a28e0f905f9f6f1e13c6c7b45";
        mockMvc.perform(post("/api/v1/incidents/{id}/approve", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"approval_id":"apr-approve-1","approved_action":"service.restart",
                 "approved_params":{"service":"payments"},
                 "approved_params_hash":"sha256:%s","operator":"oncall-a"}
                """.formatted("2".repeat(64))))
            .andExpect(status().isConflict())
            .andExpect(jsonPath("$.code").value("APPROVAL_BINDING_MISMATCH"));
        var approveBody = """
            {"approval_id":"apr-approve-1","approved_action":"service.restart",
             "approved_params":{"service":"payments"},
             "approved_params_hash":"%s","operator":"oncall-a"}
            """.formatted(goodHash);
        mockMvc.perform(post("/api/v1/incidents/{id}/approve", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content(approveBody))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("REMEDIATING"))
            .andExpect(jsonPath("$.approval.decision").value("approved"))
            .andExpect(jsonPath("$.recovery_workflow.triggered").value(false))
            .andExpect(jsonPath("$.job.action").value("service.restart"))
            .andExpect(jsonPath("$.job.status").value("QUEUED"))
            .andExpect(jsonPath("$.job.source").value("approval"))
            .andExpect(jsonPath("$.job.params.service").value("payments"))
            .andExpect(jsonPath("$.job.params_hash").value(goodHash));
        mockMvc.perform(post("/api/v1/incidents/{id}/approve", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content(approveBody))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.idempotent").value(true));
        var timeline = read(mockMvc.perform(get(
            "/api/v1/incidents/{id}/timeline",
            incidentId
        ).header("Authorization", "Bearer " + TOKEN)).andReturn());
        var events = (java.util.List<Map<String, Object>>) timeline.get("events");
        assertThat(events.stream().filter(e -> "approval_approved".equals(e.get("event_type"))).count())
            .isEqualTo(1);
        assertThat(events.stream().filter(e ->
            "recovery_workflow_requested".equals(e.get("event_type"))
        ).count()).isEqualTo(1);

        var rejectId = (String) createIncident("fp-reject").get("incident_id");
        transitionOk(rejectId, "REMEDIATING", "r-rem");
        transitionOk(rejectId, "AI_ANALYZING", "r-ai");
        mockMvc.perform(post("/api/v1/incidents/{id}/transition", rejectId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"target_status":"AWAITING_HUMAN","approval_id":"apr-reject-2",
                 "proposed_action":"service.restart",
                 "approved_params":{"service":"payments"}}
                """))
            .andExpect(status().isOk());
        var rejectBody = """
            {"approval_id":"apr-reject-2","operator":"oncall-b","reason":"not safe"}
            """;
        mockMvc.perform(post("/api/v1/incidents/{id}/reject", rejectId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content(rejectBody))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("ESCALATED"))
            .andExpect(jsonPath("$.approval.decision").value("rejected"))
            .andExpect(jsonPath("$.idempotent").value(false));
        mockMvc.perform(post("/api/v1/incidents/{id}/reject", rejectId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content(rejectBody))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.idempotent").value(true));

        var expiryId = (String) createIncident("fp-expiry").get("incident_id");
        transitionOk(expiryId, "REMEDIATING", "e-rem");
        transitionOk(expiryId, "AI_ANALYZING", "e-ai");
        var soon = dev.lanshi.aiops.domain.time.Timestamps.isoformatZ(
            java.time.Instant.now().plusMillis(80)
        );
        mockMvc.perform(post("/api/v1/incidents/{id}/transition", expiryId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"target_status":"AWAITING_HUMAN","approval_id":"apr-expired-1",
                 "proposed_action":"service.restart",
                 "approved_params":{"service":"payments"},
                 "approval_expires_at":"%s"}
                """.formatted(soon)))
            .andExpect(status().isOk());
        Thread.sleep(120);
        mockMvc.perform(post("/api/v1/incidents/{id}/approve", expiryId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"approval_id":"apr-expired-1","approved_action":"service.restart",
                 "approved_params":{"service":"payments"},"operator":"oncall-b"}
                """))
            .andExpect(status().isConflict())
            .andExpect(jsonPath("$.code").value("APPROVAL_EXPIRED"));
    }

    @Test
    void aiDiagnosisPolicyApprovalAndAutoExecution() throws Exception {
        var incidentId = (String) createIncident("fp-ai-diagnosis").get("incident_id");
        transitionOk(incidentId, "REMEDIATING", "ai-rem");
        mockMvc.perform(post("/api/v1/incidents/{id}/execution", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"request_id":"ai-exec-fail","action":"service.restart",
                 "target":"node-1","success":false,"result":{}}
                """))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("AI_ANALYZING"));

        var invalid = """
            {"incident_id":"%s","diagnosis":"x","confidence":4.2,
             "recommendation":"r","proposed_action":"service.restart",
             "risk_level":"low","require_human":false,"evidence":[],
             "reasoning_summary":"s"}
            """.formatted(incidentId);
        mockMvc.perform(post("/api/v1/incidents/{id}/ai-diagnosis", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content(invalid))
            .andExpect(status().isUnprocessableContent())
            .andExpect(jsonPath("$.code").value("AI_INVALID_OUTPUT"));
        mockMvc.perform(post("/api/v1/incidents/{id}/ai-diagnosis", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content(invalid.replace("4.2", "0.5").replace(
                "service.restart",
                "shell.arbitrary"
            )))
            .andExpect(status().isUnprocessableContent())
            .andExpect(jsonPath("$.code").value("AI_UNKNOWN_ACTION"));
        mockMvc.perform(get("/api/v1/incidents/{id}", incidentId)
            .header("Authorization", "Bearer " + TOKEN))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("AI_ANALYZING"))
            .andExpect(jsonPath("$.ai_diagnosis").doesNotExist());

        var diagnosis = """
            {"incident_id":"%s","diagnosis":"worker stuck","confidence":0.9,
             "recommendation":"restart service","proposed_action":"service.restart",
             "risk_level":"low","require_human":false,
             "evidence":[{"kind":"log","ref":"logs:12"}],
             "reasoning_summary":"stuck worker needs restart"}
            """.formatted(incidentId);
        mockMvc.perform(post("/api/v1/incidents/{id}/ai-diagnosis", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content(diagnosis))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("AWAITING_HUMAN"))
            .andExpect(jsonPath("$.ai_diagnosis.risk_level").value("medium"))
            .andExpect(jsonPath("$.ai_diagnosis.require_human").value(true))
            .andExpect(jsonPath("$.policy.risk_level").value("medium"))
            .andExpect(jsonPath("$.policy.auto_executable").value(false))
            .andExpect(jsonPath("$.approval.decision").value("pending"))
            .andExpect(jsonPath("$.next_status").value("AWAITING_HUMAN"));
        var approvals = read(mockMvc.perform(get(
            "/api/v1/incidents/{id}/approvals",
            incidentId
        ).header("Authorization", "Bearer " + TOKEN)).andReturn());
        assertThat(approvals.get("total")).isEqualTo(1);

        var autoId = (String) createIncident("fp-ai-auto").get("incident_id");
        transitionOk(autoId, "REMEDIATING", "auto-rem");
        mockMvc.perform(post("/api/v1/incidents/{id}/execution", autoId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"request_id":"auto-exec-fail","action":"service.restart",
                 "target":"node-1","success":false,"result":{}}
                """))
            .andExpect(status().isOk());
        mockMvc.perform(post("/api/v1/incidents/{id}/ai-diagnosis", autoId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content(diagnosis.replace(incidentId, autoId)
                .replace("service.restart", "service.status")))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("REMEDIATING"))
            .andExpect(jsonPath("$.policy.auto_executable").value(true))
            .andExpect(jsonPath("$.approval").doesNotExist())
            .andExpect(jsonPath("$.job.action").value("service.status"))
            .andExpect(jsonPath("$.job.source").value("ai"))
            .andExpect(jsonPath("$.next_status").value("REMEDIATING"));
    }

    @Test
    void triageGuidanceSupersedesApprovalsAndRejectsStaleDiagnosis() throws Exception {
        var incidentId = (String) createIncident("fp-guidance").get("incident_id");
        transitionOk(incidentId, "REMEDIATING", "g-rem");
        transitionOk(incidentId, "AI_ANALYZING", "g-ai");
        mockMvc.perform(post("/api/v1/incidents/{id}/transition", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"target_status":"AWAITING_HUMAN","approval_id":"apr-guidance-1",
                 "proposed_action":"service.restart",
                 "approved_params":{"service":"payments"}}
                """))
            .andExpect(status().isOk());
        var guidanceBody = """
            {"request_id":"guide-1","operator":"oncall-a",
             "guidance":"please inspect the worker logs first"}
            """;
        mockMvc.perform(post("/api/v1/incidents/{id}/guidance", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content(guidanceBody))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("AI_ANALYZING"))
            .andExpect(jsonPath("$.triage_guidance.request_id").value("guide-1"))
            .andExpect(jsonPath("$.triage_guidance.previous_status").value("AWAITING_HUMAN"))
            .andExpect(jsonPath("$.event.event_type").value("operator_guidance"))
            .andExpect(jsonPath("$.transition_event.event_type").value("status_transition"))
            .andExpect(jsonPath("$.idempotent").value(false));
        mockMvc.perform(post("/api/v1/incidents/{id}/guidance", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content(guidanceBody))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.idempotent").value(true));
        mockMvc.perform(get("/api/v1/incidents/{id}/approvals", incidentId)
            .header("Authorization", "Bearer " + TOKEN))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.approvals[0].decision").value("superseded"));
        var diagnosis = """
            {"incident_id":"%s","guidance_request_id":"wrong-round",
             "diagnosis":"worker stuck","confidence":0.9,
             "recommendation":"restart service","proposed_action":"service.restart",
             "risk_level":"medium","require_human":true,
             "evidence":[{"kind":"log","ref":"logs:12"}],
             "reasoning_summary":"stuck worker needs restart"}
            """.formatted(incidentId);
        mockMvc.perform(post("/api/v1/incidents/{id}/ai-diagnosis", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content(diagnosis))
            .andExpect(status().isConflict())
            .andExpect(jsonPath("$.code").value("STALE_DIAGNOSIS"))
            .andExpect(jsonPath("$.details.current_guidance_request_id").value("guide-1"));
    }

    private void transitionOk(
        String incidentId,
        String target,
        String requestId
    ) throws Exception {
        mockMvc.perform(post("/api/v1/incidents/{id}/transition", incidentId)
            .header("Authorization", "Bearer " + TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"target_status":"%s","request_id":"%s"}
                """.formatted(target, requestId)))
            .andExpect(status().isOk());
    }
}
