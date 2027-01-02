package dev.lanshi.aiops.interfaces.http;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import dev.lanshi.aiops.application.changes.ChangeService;
import dev.lanshi.aiops.application.identity.UserService;
import dev.lanshi.aiops.application.incident.IncidentService;
import dev.lanshi.aiops.application.jobs.JobService;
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
import java.time.temporal.ChronoUnit;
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

class ChangesControllerWebTest {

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
                "sqlite:///" + tempDir.resolve("changes.db"),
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
            new ChangesController(
                new ChangeService(repository),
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
    void recordsChangesListsThemAndCorrelatesWithIncident()
        throws Exception {
        var now = Instant.now();
        var changeBody = new LinkedHashMap<String, Object>();
        changeBody.put("source", "DEPLOY");
        changeBody.put("service", "payments");
        changeBody.put("summary", "deploy payments v1.2");
        changeBody.put(
            "details",
            Map.of(
                "version",
                "1.2",
                "token",
                "must-not-persist"
            )
        );
        changeBody.put(
            "changed_at",
            Timestamps.isoformatZ(now.minus(10, ChronoUnit.MINUTES))
        );
        var changed = mockMvc.perform(
            post("/api/v1/changes")
                .header("Authorization", "Bearer " + TOKEN)
                .contentType(MediaType.APPLICATION_JSON)
                .content(codec.write(changeBody))
        ).andReturn();
        assertThat(changed.getResponse().getStatus()).isEqualTo(201);
        var change = read(changed);
        assertThat(String.valueOf(change.get("change_id")))
            .startsWith("CHG-");
        assertThat(change)
            .containsEntry("source", "deploy")
            .containsEntry("service", "payments")
            .containsEntry("created_by", "service");
        var details = (Map<String, Object>) change.get("details");
        assertThat(details)
            .containsEntry("version", "1.2")
            .containsEntry("token", "[REDACTED]");
        assertThat(codec.write(change))
            .doesNotContain("must-not-persist");

        var unknownMachine = new LinkedHashMap<>(changeBody);
        unknownMachine.put("machine_id", "missing-host");
        var missing = mockMvc.perform(
            post("/api/v1/changes")
                .header("Authorization", "Bearer " + TOKEN)
                .contentType(MediaType.APPLICATION_JSON)
                .content(codec.write(unknownMachine))
        ).andReturn();
        assertThat(missing.getResponse().getStatus()).isEqualTo(404);
        assertThat(read(missing))
            .containsEntry("code", "MACHINE_NOT_FOUND");

        var listed = mockMvc.perform(
            get(
                "/api/v1/changes?service=payments&source=DEPLOY&from={from}&to={to}",
                Timestamps.isoformatZ(now.minus(1, ChronoUnit.HOURS)),
                Timestamps.isoformatZ(now)
            ).header("Authorization", "Bearer " + TOKEN)
        ).andReturn();
        assertThat(listed.getResponse().getStatus()).isEqualTo(200);
        var listBody = read(listed);
        assertThat(listBody)
            .containsEntry("total", 1)
            .containsEntry("limit", 100)
            .containsEntry("offset", 0);
        assertThat((List<?>) listBody.get("items")).hasSize(1);
        var badFrom = mockMvc.perform(
            get("/api/v1/changes?from=not-a-date")
                .header("Authorization", "Bearer " + TOKEN)
        ).andReturn();
        assertThat(badFrom.getResponse().getStatus()).isEqualTo(422);
        assertThat(
            mockMvc.perform(get("/api/v1/changes")).andReturn()
                .getResponse().getStatus()
        ).isEqualTo(401);

        var incidentBody = new LinkedHashMap<String, Object>();
        incidentBody.put("source", "alertmanager");
        incidentBody.put("service", "payments");
        incidentBody.put("target", "node-1");
        incidentBody.put("severity", "high");
        incidentBody.put("fingerprint", "fp-change-1");
        incidentBody.put("alert", Map.of("alert_name", "HighErrorRate"));
        incidentBody.put("occurred_at", Timestamps.isoformatZ(now));
        var incidentResult = mockMvc.perform(
            post("/api/v1/incidents")
                .header("Authorization", "Bearer " + TOKEN)
                .contentType(MediaType.APPLICATION_JSON)
                .content(codec.write(incidentBody))
        ).andReturn();
        assertThat(incidentResult.getResponse().getStatus()).isEqualTo(201);
        var incidentId = String.valueOf(
            read(incidentResult).get("incident_id")
        );
        var related = mockMvc.perform(
            get(
                "/api/v1/incidents/{id}/changes?window_minutes=30",
                incidentId
            ).header("Authorization", "Bearer " + TOKEN)
        ).andReturn();
        assertThat(related.getResponse().getStatus()).isEqualTo(200);
        var relatedBody = read(related);
        assertThat(relatedBody)
            .containsEntry("incident_id", incidentId)
            .containsEntry("service", "payments")
            .containsEntry("window_minutes", 30)
            .containsEntry("total", 1);
        var relatedItems = (List<Map<String, Object>>) relatedBody.get(
            "items"
        );
        assertThat(relatedItems.getFirst().get("change_id"))
            .isEqualTo(change.get("change_id"));
        var invalidWindow = mockMvc.perform(
            get(
                "/api/v1/incidents/{id}/changes?window_minutes=0",
                incidentId
            ).header("Authorization", "Bearer " + TOKEN)
        ).andReturn();
        assertThat(invalidWindow.getResponse().getStatus()).isEqualTo(422);
        var missingIncident = mockMvc.perform(
            get("/api/v1/incidents/INC-MISSING/changes")
                .header("Authorization", "Bearer " + TOKEN)
        ).andReturn();
        assertThat(missingIncident.getResponse().getStatus())
            .isEqualTo(404);
    }
}
