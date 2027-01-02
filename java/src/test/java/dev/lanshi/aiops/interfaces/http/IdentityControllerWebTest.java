package dev.lanshi.aiops.interfaces.http;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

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
import java.nio.file.Path;
import java.time.Instant;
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

class IdentityControllerWebTest {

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
            "sqlite:///" + tempDir.resolve("identity.db"),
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
        var identityRepository = new IdentityRepository(database, codec);
        var userService = new UserService(database, identityRepository);
        var repository = new IncidentRepository(database, codec);
        var jobService = new JobService(database, repository, settings);
        var incidentService = new IncidentService(
            database,
            repository,
            settings,
            jobService,
            new AiPolicyService(settings)
        );
        var authenticator = new RequestAuthenticator(settings, userService);
        mockMvc = MockMvcBuilders.standaloneSetup(
            new IdentityController(settings, authenticator, userService),
            new PlatformAuditController(authenticator, userService),
            new IncidentsController(incidentService, authenticator)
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

    private Map<String, Object> read(MvcResult result) throws Exception {
        return codec.readMap(
            result.getResponse().getContentAsString(java.nio.charset.StandardCharsets.UTF_8)
        );
    }

    private Map<String, Object> createUser(String username, String role)
        throws Exception {
        return read(mockMvc.perform(post("/api/v1/users")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"username":"%s","display_name":"%s","role":"%s"}
                """.formatted(username, username, role)))
            .andExpect(status().isOk())
            .andReturn());
    }

    private Map<String, Object> createToken(String userId, String label)
        throws Exception {
        return read(mockMvc.perform(post(
            "/api/v1/users/{id}/tokens",
            userId
        )
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"label\":\"" + label + "\"}"))
            .andExpect(status().isOk())
            .andReturn());
    }

    @Test
    void usersTokensRbacActorBindingAndPlatformAudit() throws Exception {
        mockMvc.perform(post("/api/v1/auth/login")
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"username":"test-admin","password":"correct horse battery staple"}
                """))
            .andExpect(status().isServiceUnavailable())
            .andExpect(jsonPath("$.code").value("AUTH_NOT_CONFIGURED"));
        mockMvc.perform(get("/api/v1/auth/whoami")
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(header().string("Cache-Control", "no-store"))
            .andExpect(jsonPath("$.username").value("service"))
            .andExpect(jsonPath("$.role").value("admin"))
            .andExpect(jsonPath("$.auth_method").value("service_token"));

        var viewer = createUser("viewer1", "viewer");
        var operator = createUser("operator1", "operator");
        var admin = createUser("owner1", "admin");
        assertThat(viewer.get("role")).isEqualTo("viewer");
        assertThat(operator.get("active")).isEqualTo(true);
        mockMvc.perform(post("/api/v1/users")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"username\":\"viewer1\",\"role\":\"viewer\"}"))
            .andExpect(status().isConflict())
            .andExpect(jsonPath("$.code").value("CONFLICT"));

        var viewerToken = createToken((String) viewer.get("user_id"), "dashboard");
        var operatorToken = createToken((String) operator.get("user_id"), "cli");
        var adminToken = createToken((String) admin.get("user_id"), "admin-cli");
        for (var info : java.util.List.of(viewerToken, operatorToken, adminToken)) {
            assertThat((String) info.get("token")).startsWith("aiops_");
            assertThat(info.get("token_type")).isEqualTo("Bearer");
            assertThat((String) info.get("token_id")).startsWith("tok-");
            assertThat(info).doesNotContainKey("token_hash");
        }
        var plaintexts = java.util.List.of(
            (String) viewerToken.get("token"),
            (String) operatorToken.get("token"),
            (String) adminToken.get("token")
        );
        var listing = read(mockMvc.perform(get(
            "/api/v1/users/{id}/tokens",
            viewer.get("user_id")
        ).header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andReturn());
        assertThat(String.valueOf(listing)).doesNotContain(
            plaintexts.get(0),
            plaintexts.get(1),
            plaintexts.get(2)
        );
        var rows = database.jdbc().queryForList(
            "SELECT token_hash, token_prefix FROM user_tokens"
        );
        assertThat(rows).isNotEmpty();
        var storedText = String.valueOf(rows);
        for (var plaintext : plaintexts) {
            assertThat(storedText).doesNotContain(plaintext);
        }
        assertThat(rows).allSatisfy(row -> {
            assertThat(String.valueOf(row.get("token_hash"))).hasSize(64);
            assertThat(String.valueOf(row.get("token_prefix")))
                .startsWith("aiops_");
        });

        var viewerHeaders = "Bearer " + viewerToken.get("token");
        var operatorHeaders = "Bearer " + operatorToken.get("token");
        var adminHeaders = "Bearer " + adminToken.get("token");
        mockMvc.perform(get("/api/v1/incidents").header("Authorization", viewerHeaders))
            .andExpect(status().isOk());
        mockMvc.perform(post("/api/v1/incidents")
            .header("Authorization", viewerHeaders)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"source":"alertmanager","service":"svc","target":"host-a",
                 "severity":"high","fingerprint":"fp-viewer"}
                """))
            .andExpect(status().isForbidden())
            .andExpect(jsonPath("$.code").value("FORBIDDEN"));
        mockMvc.perform(post("/api/v1/users")
            .header("Authorization", operatorHeaders)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"username\":\"nope\",\"role\":\"viewer\"}"))
            .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/v1/users").header("Authorization", operatorHeaders))
            .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/v1/auth/whoami").header("Authorization", operatorHeaders))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.role").value("operator"));

        var incidentId = (String) read(mockMvc.perform(post("/api/v1/incidents")
            .header("Authorization", operatorHeaders)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"source":"alertmanager","service":"svc","target":"host-a",
                 "severity":"high","fingerprint":"fp-actor"}
                """))
            .andExpect(status().isCreated())
            .andReturn()).get("incident_id");
        mockMvc.perform(post("/api/v1/incidents/{id}/ack", incidentId)
            .header("Authorization", operatorHeaders)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"request_id\":\"ack-spoof\",\"operator\":\"someone-else\"}"))
            .andExpect(status().isForbidden())
            .andExpect(jsonPath("$.details.authenticated_user").value("operator1"));
        mockMvc.perform(post("/api/v1/incidents/{id}/ack", incidentId)
            .header("Authorization", operatorHeaders)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"request_id\":\"ack-actor\",\"note\":\"authenticated\"}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.event.operator").value("operator1"));

        mockMvc.perform(post("/api/v1/incidents/{id}/transition", incidentId)
            .header("Authorization", operatorHeaders)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"target_status\":\"REMEDIATING\"}"))
            .andExpect(status().isOk());
        mockMvc.perform(post("/api/v1/incidents/{id}/transition", incidentId)
            .header("Authorization", operatorHeaders)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"target_status\":\"AI_ANALYZING\"}"))
            .andExpect(status().isOk());
        mockMvc.perform(post("/api/v1/incidents/{id}/transition", incidentId)
            .header("Authorization", operatorHeaders)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"target_status":"AWAITING_HUMAN","approval_id":"apr-actor",
                 "proposed_action":"service.restart",
                 "approved_params":{"service":"nginx"}}
                """))
            .andExpect(status().isOk());
        mockMvc.perform(post("/api/v1/incidents/{id}/approve", incidentId)
            .header("Authorization", operatorHeaders)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"approval_id":"apr-actor","approved_action":"service.restart",
                 "approved_params":{"service":"nginx"},"operator":"not-operator1"}
                """))
            .andExpect(status().isForbidden());
        mockMvc.perform(post("/api/v1/incidents/{id}/approve", incidentId)
            .header("Authorization", operatorHeaders)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"approval_id":"apr-actor","approved_action":"service.restart",
                 "approved_params":{"service":"nginx"}}
                """))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.approval.approved_by").value("operator1"));

        mockMvc.perform(delete(
            "/api/v1/users/{id}/tokens/{tokenId}",
            viewer.get("user_id"),
            viewerToken.get("token_id")
        ).header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.revoked").value(true));
        mockMvc.perform(get("/api/v1/incidents").header("Authorization", viewerHeaders))
            .andExpect(status().isUnauthorized());

        var past = Timestamps.isoformatZ(Instant.now().minusSeconds(5));
        mockMvc.perform(post("/api/v1/users/{id}/tokens", operator.get("user_id"))
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"label":"expired","expires_at":"%s"}
                """.formatted(past)))
            .andExpect(status().isUnprocessableContent())
            .andExpect(jsonPath("$.code").value("VALIDATION_ERROR"));

        var shortToken = (String) read(mockMvc.perform(post(
            "/api/v1/users/{id}/tokens",
            operator.get("user_id")
        )
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"label":"short","expires_at":"%s"}
                """.formatted(Timestamps.isoformatZ(Instant.now().plusMillis(300)))))
            .andExpect(status().isOk())
            .andReturn()).get("token");
        Thread.sleep(450);
        mockMvc.perform(get("/api/v1/incidents")
            .header("Authorization", "Bearer " + shortToken))
            .andExpect(status().isUnauthorized());

        mockMvc.perform(patch("/api/v1/users/{id}", operator.get("user_id"))
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"active\":false}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.active").value(false));
        mockMvc.perform(get("/api/v1/incidents").header("Authorization", operatorHeaders))
            .andExpect(status().isUnauthorized());
        mockMvc.perform(post("/api/v1/users/{id}/tokens", operator.get("user_id"))
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"label\":\"inactive\"}"))
            .andExpect(status().isConflict());

        mockMvc.perform(patch("/api/v1/users/{id}", admin.get("user_id"))
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"role\":\"viewer\"}"))
            .andExpect(status().isConflict())
            .andExpect(jsonPath("$.code").value("CONFLICT"));
        createUser("owner2", "admin");
        mockMvc.perform(patch("/api/v1/users/{id}", admin.get("user_id"))
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"role\":\"viewer\"}"))
            .andExpect(status().isOk());
        mockMvc.perform(get("/api/v1/users").header("Authorization", adminHeaders))
            .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/v1/users").header("Authorization", AUTH))
            .andExpect(status().isOk());

        var platformAudit = read(mockMvc.perform(get("/api/v1/audit/platform")
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andReturn());
        var actions = ((java.util.List<Map<String, Object>>) platformAudit.get("items"))
            .stream()
            .map(item -> item.get("action"))
            .toList();
        assertThat(actions).contains(
            "user_created",
            "token_created",
            "token_revoked",
            "user_updated"
        );
        assertThat(String.valueOf(platformAudit)).doesNotContain(
            plaintexts.get(0),
            plaintexts.get(1),
            plaintexts.get(2)
        );
    }
}
