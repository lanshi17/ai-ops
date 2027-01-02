package dev.lanshi.aiops.interfaces.http;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import dev.lanshi.aiops.application.identity.UserService;
import dev.lanshi.aiops.application.incident.IncidentService;
import dev.lanshi.aiops.application.jobs.JobService;
import dev.lanshi.aiops.application.maintenance.MaintenanceWindowService;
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

class MaintenanceWindowsControllerWebTest {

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
                "sqlite:///" + tempDir.resolve("maintenance.db"),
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
        var userService = new UserService(
            database,
            new IdentityRepository(database, codec)
        );
        var authenticator = new RequestAuthenticator(
            settings,
            userService
        );
        mockMvc = MockMvcBuilders.standaloneSetup(
            new IncidentsController(incidentService, authenticator),
            new MaintenanceWindowsController(
                new MaintenanceWindowService(repository),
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

    private Map<String, Object> windowPayload() {
        var now = Instant.now();
        var body = new LinkedHashMap<String, Object>();
        body.put("name", "payments deploy");
        body.put("service", "payments");
        body.put("alert_name", "HighErrorRate");
        body.put(
            "starts_at",
            Timestamps.isoformatZ(
                now.minus(5, ChronoUnit.MINUTES)
            )
        );
        body.put(
            "ends_at",
            Timestamps.isoformatZ(now.plus(1, ChronoUnit.HOURS))
        );
        body.put("reason", "release window");
        return body;
    }

    private Map<String, Object> incidentPayload(String fingerprint) {
        var body = new LinkedHashMap<String, Object>();
        body.put("source", "alertmanager");
        body.put("service", "payments");
        body.put("target", "node-1");
        body.put("severity", "high");
        body.put("fingerprint", fingerprint);
        body.put("alert", Map.of("alert_name", "HighErrorRate"));
        body.put("occurred_at", "2026-12-21T07:00:00Z");
        return body;
    }

    @Test
    @SuppressWarnings("unchecked")
    void createsListsDeactivatesSuppressesAndResumesIncidents()
        throws Exception {
        mockMvc.perform(get("/api/v1/maintenance-windows"))
            .andExpect(result ->
                assertThat(result.getResponse().getStatus())
                    .isEqualTo(401)
            );
        var created = mockMvc.perform(
            post("/api/v1/maintenance-windows")
                .header("Authorization", "Bearer " + TOKEN)
                .contentType(MediaType.APPLICATION_JSON)
                .content(codec.write(windowPayload()))
        ).andReturn();
        assertThat(created.getResponse().getStatus()).isEqualTo(201);
        var window = read(created);
        var windowId = String.valueOf(window.get("window_id"));
        assertThat(windowId).startsWith("MW-");
        assertThat(window)
            .containsEntry("name", "payments deploy")
            .containsEntry("service", "payments")
            .containsEntry("alert_name", "HighErrorRate")
            .containsEntry("active", true)
            .containsEntry("created_by", "service")
            .containsKey("created_at");

        var listed = mockMvc.perform(
            get("/api/v1/maintenance-windows?active=true&limit=10")
                .header("Authorization", "Bearer " + TOKEN)
        ).andReturn();
        assertThat(listed.getResponse().getStatus()).isEqualTo(200);
        var listBody = read(listed);
        assertThat(listBody)
            .containsEntry("limit", 10)
            .containsEntry("offset", 0);
        var items = (List<Map<String, Object>>) listBody.get("items");
        assertThat(items)
            .extracting(item -> item.get("window_id"))
            .containsExactly(windowId);
        var invalidLimit = mockMvc.perform(
            get("/api/v1/maintenance-windows?limit=0")
                .header("Authorization", "Bearer " + TOKEN)
        ).andReturn();
        assertThat(invalidLimit.getResponse().getStatus()).isEqualTo(422);
        assertThat(read(invalidLimit))
            .containsEntry("code", "VALIDATION_ERROR");

        var suppressed = mockMvc.perform(
            post("/api/v1/incidents")
                .header("Authorization", "Bearer " + TOKEN)
                .contentType(MediaType.APPLICATION_JSON)
                .content(codec.write(incidentPayload("fp-maint-1")))
        ).andReturn();
        assertThat(suppressed.getResponse().getStatus()).isIn(200, 201);
        assertThat(read(suppressed))
            .containsEntry("status", "SUPPRESSED")
            .containsEntry("suppressed", true);

        var deactivated = mockMvc.perform(
            delete("/api/v1/maintenance-windows/{id}", windowId)
                .header("Authorization", "Bearer " + TOKEN)
        ).andReturn();
        assertThat(deactivated.getResponse().getStatus()).isEqualTo(200);
        assertThat(read(deactivated)).containsEntry("active", false);
        var activeAfter = mockMvc.perform(
            get("/api/v1/maintenance-windows?active=true")
                .header("Authorization", "Bearer " + TOKEN)
        ).andReturn();
        assertThat((List<?>) read(activeAfter).get("items")).isEmpty();

        var resumed = mockMvc.perform(
            post("/api/v1/incidents")
                .header("Authorization", "Bearer " + TOKEN)
                .contentType(MediaType.APPLICATION_JSON)
                .content(codec.write(incidentPayload("fp-maint-1")))
        ).andReturn();
        assertThat(resumed.getResponse().getStatus()).isEqualTo(201);
        assertThat(read(resumed)).containsEntry("status", "RECEIVED");

        var missing = mockMvc.perform(
            delete("/api/v1/maintenance-windows/MW-2026-MISSING")
                .header("Authorization", "Bearer " + TOKEN)
        ).andReturn();
        assertThat(missing.getResponse().getStatus()).isEqualTo(404);
        assertThat(read(missing))
            .containsEntry("code", "MAINTENANCE_WINDOW_NOT_FOUND");

        var badPayload = windowPayload();
        badPayload.put(
            "ends_at",
            Timestamps.isoformatZ(
                Instant.now().minus(1, ChronoUnit.HOURS)
            )
        );
        var invalid = mockMvc.perform(
            post("/api/v1/maintenance-windows")
                .header("Authorization", "Bearer " + TOKEN)
                .contentType(MediaType.APPLICATION_JSON)
                .content(codec.write(badPayload))
        ).andReturn();
        assertThat(invalid.getResponse().getStatus()).isEqualTo(422);
        assertThat(read(invalid))
            .containsEntry("code", "VALIDATION_ERROR");
    }
}
