package dev.lanshi.aiops.interfaces.http;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import dev.lanshi.aiops.application.incident.IncidentService;
import dev.lanshi.aiops.application.jobs.JobService;
import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.integrations.ai.AiPolicyService;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import dev.lanshi.aiops.infrastructure.persistence.Database;
import dev.lanshi.aiops.infrastructure.persistence.IdentityRepository;
import dev.lanshi.aiops.infrastructure.persistence.IncidentRepository;
import dev.lanshi.aiops.application.identity.UserService;
import java.nio.file.Path;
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

class JobsControllerWebTest {

    private static final String TOKEN = "test-api-token";
    private static final String AUTH = "Bearer " + TOKEN;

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
            "sqlite:///" + tempDir.resolve("jobs.db"),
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
        var incidentService = new IncidentService(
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
        var authenticator = new RequestAuthenticator(settings, userService);
        mockMvc = MockMvcBuilders.standaloneSetup(
            new IncidentsController(incidentService, authenticator),
            new JobsController(jobService, incidentService, authenticator)
        )
            .setControllerAdvice(new ApiExceptionHandler())
            .setMessageConverters(new JacksonJsonHttpMessageConverter(mapper))
            .addFilters(new RequestIdFilter(settings, mapper))
            .build();
    }

    @AfterEach
    void tearDown() {
        database.close();
    }

    @Test
    void approvalJobClaimHeartbeatCompleteAndIncidentClose() throws Exception {
        registerMachine("node-1");
        var incidentId = (String) createIncident("fp-job-flow").get("incident_id");
        transition(incidentId, "REMEDIATING");
        transition(incidentId, "AI_ANALYZING");
        mockMvc.perform(post("/api/v1/incidents/{id}/transition", incidentId)
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"target_status":"AWAITING_HUMAN","approval_id":"apr-job-1",
                 "proposed_action":"service.restart",
                 "approved_params":{"service":"payments"}}
                """))
            .andExpect(status().isOk());
        var approved = read(mockMvc.perform(post(
            "/api/v1/incidents/{id}/approve",
            incidentId
        )
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"approval_id":"apr-job-1","approved_action":"service.restart",
                 "approved_params":{"service":"payments"},"operator":"oncall-a"}
                """))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("REMEDIATING"))
            .andExpect(jsonPath("$.recovery_workflow.triggered").value(false))
            .andReturn());
        @SuppressWarnings("unchecked")
        var job = (Map<String, Object>) approved.get("job");
        assertThat(job.get("status")).isEqualTo("QUEUED");
        assertThat(job.get("machine_id")).isEqualTo("node-1");
        assertThat(job.get("action")).isEqualTo("service.restart");
        var jobId = (String) job.get("job_id");

        var claimed = read(mockMvc.perform(post(
            "/api/v1/machines/{id}/jobs/claim",
            "node-1"
        )
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"worker_id\":\"worker-1\",\"lease_seconds\":60}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.job.job_id").value(jobId))
            .andReturn());
        var claimedJob = (Map<String, Object>) claimed.get("job");
        var leaseToken = (String) claimedJob.get("lease_token");
        assertThat(leaseToken).isNotBlank();

        mockMvc.perform(post("/api/v1/machines/{id}/jobs/claim", "node-1")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.job").doesNotExist());

        mockMvc.perform(post("/api/v1/jobs/{id}/heartbeat", jobId)
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"lease_token\":\"" + leaseToken + "\"}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("RUNNING"));

        mockMvc.perform(post("/api/v1/jobs/{id}/complete", jobId)
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"lease_token":"%s",
                 "result":{"state":"active","health_check":{"healthy":true}},
                 "exit_code":0,"duration_ms":15,"log_summary":"restarted service"}
                """.formatted(leaseToken)))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("SUCCEEDED"));
        mockMvc.perform(get("/api/v1/incidents/{id}", incidentId)
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("CLOSED"));
        var timeline = read(mockMvc.perform(get(
            "/api/v1/incidents/{id}/timeline",
            incidentId
        ).header("Authorization", AUTH)).andReturn());
        var events = (java.util.List<Map<String, Object>>) timeline.get("events");
        assertThat(events.stream().map(event -> event.get("event_type")))
            .contains("action_executed", "health_check_reported", "incident_resolved");

        mockMvc.perform(post("/api/v1/jobs/{id}/complete", jobId)
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"lease_token":"%s","result":{"state":"active"},"exit_code":0}
                """.formatted(leaseToken)))
            .andExpect(status().isConflict())
            .andExpect(jsonPath("$.code").value("JOB_LEASE_INVALID"));
    }

    @Test
    void manualJobValidationIdempotencyLeaseReclaimAndLogs() throws Exception {
        registerMachine("node-2");
        mockMvc.perform(post("/api/v1/jobs")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"action":"unknown.action","target":"node-2",
                 "params":{}}
                """))
            .andExpect(status().isNotFound())
            .andExpect(jsonPath("$.code").value("UNKNOWN_ACTION_ID"));
        mockMvc.perform(post("/api/v1/jobs")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"action":"service.status","target":"node-2",
                 "params":{"service":"bad value; rm -rf /"}}
                """))
            .andExpect(status().isUnprocessableContent())
            .andExpect(jsonPath("$.code").value("VALIDATION_ERROR"));

        var jobBody = """
            {"action":"service.status","target":"node-2",
             "params":{"service":"payments"},"idempotency_key":"manual-1"}
            """;
        var created = read(mockMvc.perform(post("/api/v1/jobs")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content(jobBody))
            .andExpect(status().isCreated())
            .andReturn());
        var jobId = (String) created.get("job_id");
        mockMvc.perform(post("/api/v1/jobs")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content(jobBody))
            .andExpect(status().isCreated())
            .andExpect(jsonPath("$.job_id").value(jobId));

        var claimed = read(mockMvc.perform(post(
            "/api/v1/machines/{id}/jobs/claim",
            "node-2"
        )
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"lease_seconds\":10}"))
            .andExpect(status().isOk())
            .andReturn());
        var firstToken = (String) ((Map<String, Object>) claimed.get("job"))
            .get("lease_token");
        database.jdbc().update(
            "UPDATE jobs SET lease_expires_at = ? WHERE job_id = ?",
            "2000-01-01T00:00:00.000000Z",
            jobId
        );
        var reclaimed = read(mockMvc.perform(post(
            "/api/v1/machines/{id}/jobs/claim",
            "node-2"
        )
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"lease_seconds\":10}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.job.job_id").value(jobId))
            .andExpect(jsonPath("$.job.attempts").value(2))
            .andReturn());
        var secondToken = (String) ((Map<String, Object>) reclaimed.get("job"))
            .get("lease_token");
        assertThat(secondToken).isNotEqualTo(firstToken);
        mockMvc.perform(post("/api/v1/jobs/{id}/complete", jobId)
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"lease_token":"%s","result":{},"exit_code":0}
                """.formatted(firstToken)))
            .andExpect(status().isConflict())
            .andExpect(jsonPath("$.code").value("JOB_LEASE_INVALID"));

        mockMvc.perform(post("/api/v1/jobs/{id}/logs", jobId)
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"lease_token":"%s","level":"info","message":"starting",
                 "data":{"token":"secret-value"}}
                """.formatted(secondToken)))
            .andExpect(status().isCreated())
            .andExpect(jsonPath("$.message").value("starting"));
        var logs = read(mockMvc.perform(get("/api/v1/jobs/{id}/logs", jobId)
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andReturn());
        var items = (java.util.List<Map<String, Object>>) logs.get("items");
        assertThat(items).isNotEmpty();
        assertThat(String.valueOf(logs)).doesNotContain("secret-value");

        mockMvc.perform(post("/api/v1/jobs/{id}/cancel", jobId)
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"reason\":\"operator cancelled\"}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("CANCELED"));
        mockMvc.perform(post("/api/v1/jobs/{id}/cancel", jobId)
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{}"))
            .andExpect(status().isConflict())
            .andExpect(jsonPath("$.code").value("JOB_STATE_INVALID"));

        var single = read(mockMvc.perform(post("/api/v1/jobs")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"action":"service.status","target":"node-2",
                 "params":{"service":"payments"},"max_attempts":1,
                 "lease_seconds":10}
                """))
            .andExpect(status().isCreated())
            .andReturn());
        var singleId = (String) single.get("job_id");
        mockMvc.perform(post("/api/v1/machines/{id}/jobs/claim", "node-2")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"lease_seconds\":10}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.job.job_id").value(singleId));
        database.jdbc().update(
            "UPDATE jobs SET lease_expires_at = ? WHERE job_id = ?",
            "2000-01-01T00:00:00.000000Z",
            singleId
        );
        mockMvc.perform(post("/api/v1/machines/{id}/jobs/claim", "node-2")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"lease_seconds\":10}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.job").doesNotExist());
        mockMvc.perform(get("/api/v1/jobs/{id}", singleId)
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("EXPIRED"));
        mockMvc.perform(get("/api/v1/jobs")
            .param("incident_id", "INC-missing")
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.items.length()").value(0));
    }

    private void registerMachine(String machineId) {
        database.jdbc().update(
            "INSERT INTO machines (machine_id, name, address, transport, environment, "
                + "tags, aliases, enabled, registered_via, created_at, updated_at) "
                + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            machineId,
            machineId,
            machineId + ".example.invalid",
            "ssh",
            "production",
            "[]",
            "[]",
            true,
            "test",
            "2026-12-21T00:00:00.000000Z",
            "2026-12-21T00:00:00.000000Z"
        );
    }

    private Map<String, Object> createIncident(String fingerprint) throws Exception {
        var result = mockMvc.perform(post("/api/v1/incidents")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"source":"alertmanager","service":"payments","target":"node-1",
                 "severity":"high","fingerprint":"%s",
                 "alert":{"alert_name":"HighErrorRate"}}
                """.formatted(fingerprint)))
            .andExpect(status().isCreated())
            .andReturn();
        return read(result);
    }

    private void transition(String incidentId, String target) throws Exception {
        mockMvc.perform(post("/api/v1/incidents/{id}/transition", incidentId)
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"target_status\":\"" + target + "\"}"))
            .andExpect(status().isOk());
    }

    private Map<String, Object> read(MvcResult result) throws Exception {
        return codec.readMap(
            result.getResponse().getContentAsString(java.nio.charset.StandardCharsets.UTF_8)
        );
    }
}
