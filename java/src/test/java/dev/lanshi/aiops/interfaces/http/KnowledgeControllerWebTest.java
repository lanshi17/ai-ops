package dev.lanshi.aiops.interfaces.http;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import dev.lanshi.aiops.application.identity.UserService;
import dev.lanshi.aiops.application.incident.IncidentService;
import dev.lanshi.aiops.application.jobs.JobService;
import dev.lanshi.aiops.application.knowledge.KnowledgeService;
import dev.lanshi.aiops.domain.time.Timestamps;
import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.integrations.ai.AiPolicyService;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import dev.lanshi.aiops.infrastructure.persistence.Database;
import dev.lanshi.aiops.infrastructure.persistence.IdentityRepository;
import dev.lanshi.aiops.infrastructure.persistence.IncidentRepository;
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

class KnowledgeControllerWebTest {

    private static final String TOKEN = "test-api-token";

    @TempDir
    Path tempDir;

    private Database database;
    private JsonCodec codec;
    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        var settings = Settings.fromEnv(
            Map.of(
                "AIOPS_DATABASE_URL",
                "sqlite:///" + tempDir.resolve("knowledge.db"),
                "AIOPS_API_TOKEN",
                TOKEN
            )
        );
        database = Database.open(settings);
        database.initializeSchema(settings);
        var mapper = JsonMapper.builder()
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .disable(DateTimeFeature.WRITE_DATES_AS_TIMESTAMPS)
            .build();
        codec = new JsonCodec(mapper);
        var repository = new IncidentRepository(database, codec);
        var incidentService = new IncidentService(
            database,
            repository,
            settings,
            new JobService(database, repository, settings),
            new AiPolicyService(settings)
        );
        var authenticator = new RequestAuthenticator(
            settings,
            new UserService(
                database,
                new IdentityRepository(database, codec)
            )
        );
        mockMvc = MockMvcBuilders.standaloneSetup(
            new IncidentsController(incidentService, authenticator),
            new KnowledgeController(
                new KnowledgeService(repository),
                incidentService,
                authenticator
            )
        )
            .setControllerAdvice(new ApiExceptionHandler())
            .setMessageConverters(
                new JacksonJsonHttpMessageConverter(mapper)
            )
            .addFilters(new RequestIdFilter(settings, mapper))
            .build();
    }

    @AfterEach
    void tearDown() {
        database.close();
    }

    private Map<String, Object> read(MvcResult result)
        throws Exception {
        return codec.readMap(
            result.getResponse().getContentAsString(
                StandardCharsets.UTF_8
            )
        );
    }

    @Test
    @SuppressWarnings("unchecked")
    void createsApprovesListsKnowledgeAndGeneratesIdempotentPostmortem()
        throws Exception {
        assertThat(
            mockMvc.perform(get("/api/v1/knowledge")).andReturn()
                .getResponse().getStatus()
        ).isEqualTo(401);
        var knowledgeBody = new LinkedHashMap<String, Object>();
        knowledgeBody.put("kind", "runbook");
        knowledgeBody.put("title", "HighErrorRate restart runbook");
        knowledgeBody.put("service", "payments");
        knowledgeBody.put("alert_name", "HighErrorRate");
        knowledgeBody.put("action", "service.restart");
        knowledgeBody.put(
            "summary",
            "Inspect upstream, restart service, verify health"
        );
        knowledgeBody.put(
            "content",
            Map.of("steps", List.of("check logs", "restart"))
        );
        var created = mockMvc.perform(
            post("/api/v1/knowledge")
                .header("Authorization", "Bearer " + TOKEN)
                .contentType(MediaType.APPLICATION_JSON)
                .content(codec.write(knowledgeBody))
        ).andReturn();
        assertThat(created.getResponse().getStatus()).isEqualTo(201);
        var entry = read(created);
        var entryId = String.valueOf(entry.get("entry_id"));
        assertThat(entryId).startsWith("KB-");
        assertThat(entry)
            .containsEntry("kind", "runbook")
            .containsEntry("status", "draft")
            .containsEntry("created_by", "service");
        var approved = mockMvc.perform(
            post("/api/v1/knowledge/{id}/approve", entryId)
                .header("Authorization", "Bearer " + TOKEN)
        ).andReturn();
        assertThat(approved.getResponse().getStatus()).isEqualTo(200);
        assertThat(read(approved))
            .containsEntry("status", "approved")
            .containsEntry("approved_by", "service");
        var approvedAgain = mockMvc.perform(
            post("/api/v1/knowledge/{id}/approve", entryId)
                .header("Authorization", "Bearer " + TOKEN)
        ).andReturn();
        assertThat(approvedAgain.getResponse().getStatus()).isEqualTo(200);
        assertThat(read(approvedAgain)).containsEntry("status", "approved");

        var listed = mockMvc.perform(
            get(
                "/api/v1/knowledge?service=payments&alert_name=HighErrorRate&status=approved"
            ).header("Authorization", "Bearer " + TOKEN)
        ).andReturn();
        assertThat(listed.getResponse().getStatus()).isEqualTo(200);
        var listBody = read(listed);
        assertThat(listBody)
            .containsEntry("total", 1)
            .containsEntry("limit", 50)
            .containsEntry("offset", 0);
        assertThat((List<?>) listBody.get("items")).hasSize(1);
        var fetched = mockMvc.perform(
            get("/api/v1/knowledge/{id}", entryId)
                .header("Authorization", "Bearer " + TOKEN)
        ).andReturn();
        assertThat(fetched.getResponse().getStatus()).isEqualTo(200);
        assertThat(read(fetched)).containsEntry("entry_id", entryId);
        var missing = mockMvc.perform(
            get("/api/v1/knowledge/KB-MISSING")
                .header("Authorization", "Bearer " + TOKEN)
        ).andReturn();
        assertThat(missing.getResponse().getStatus()).isEqualTo(404);
        assertThat(read(missing)).containsEntry("code", "NOT_FOUND");
        var badLimit = mockMvc.perform(
            get("/api/v1/knowledge?limit=0")
                .header("Authorization", "Bearer " + TOKEN)
        ).andReturn();
        assertThat(badLimit.getResponse().getStatus()).isEqualTo(422);

        var incidentBody = new LinkedHashMap<String, Object>();
        incidentBody.put("source", "alertmanager");
        incidentBody.put("service", "payments");
        incidentBody.put("target", "node-1");
        incidentBody.put("severity", "high");
        incidentBody.put("fingerprint", "fp-postmortem-1");
        incidentBody.put("alert", Map.of("alert_name", "HighErrorRate"));
        incidentBody.put(
            "occurred_at",
            Timestamps.isoformatZ(Instant.now())
        );
        var incident = mockMvc.perform(
            post("/api/v1/incidents")
                .header("Authorization", "Bearer " + TOKEN)
                .contentType(MediaType.APPLICATION_JSON)
                .content(codec.write(incidentBody))
        ).andReturn();
        assertThat(incident.getResponse().getStatus()).isEqualTo(201);
        var incidentId = String.valueOf(
            read(incident).get("incident_id")
        );
        var tooEarly = mockMvc.perform(
            post("/api/v1/incidents/{id}/postmortem", incidentId)
                .header("Authorization", "Bearer " + TOKEN)
        ).andReturn();
        assertThat(tooEarly.getResponse().getStatus()).isEqualTo(409);
        assertThat(read(tooEarly))
            .containsEntry("code", "INVALID_STATE_TRANSITION");

        var resolveBody = new LinkedHashMap<String, Object>();
        resolveBody.put("request_id", "close-postmortem-1");
        resolveBody.put("operator", "oncall-a");
        resolveBody.put("manual_close", true);
        resolveBody.put("resolution", "manual fix applied");
        var resolved = mockMvc.perform(
            post("/api/v1/incidents/{id}/resolve", incidentId)
                .header("Authorization", "Bearer " + TOKEN)
                .contentType(MediaType.APPLICATION_JSON)
                .content(codec.write(resolveBody))
        ).andReturn();
        assertThat(resolved.getResponse().getStatus()).isEqualTo(200);
        var postmortem = mockMvc.perform(
            post("/api/v1/incidents/{id}/postmortem", incidentId)
                .header("Authorization", "Bearer " + TOKEN)
        ).andReturn();
        assertThat(postmortem.getResponse().getStatus()).isEqualTo(201);
        var draft = read(postmortem);
        assertThat(draft)
            .containsEntry("kind", "postmortem")
            .containsEntry("status", "draft")
            .containsEntry("source_incident_id", incidentId);
        var content = (Map<String, Object>) draft.get("content");
        assertThat(content).containsEntry("incident_id", incidentId);
        var resolution = (Map<String, Object>) content.get("resolution");
        assertThat(resolution)
            .containsEntry("summary", "manual fix applied")
            .containsEntry("manual_close", true)
            .containsEntry("operator", "oncall-a")
            .containsKey("resolved_at");
        assertThat((List<?>) content.get("timeline")).isNotEmpty();
        var repeat = mockMvc.perform(
            post("/api/v1/incidents/{id}/postmortem", incidentId)
                .header("Authorization", "Bearer " + TOKEN)
        ).andReturn();
        assertThat(repeat.getResponse().getStatus()).isEqualTo(200);
        assertThat(read(repeat))
            .containsEntry("idempotent", true)
            .containsEntry("entry_id", draft.get("entry_id"));
    }
}
