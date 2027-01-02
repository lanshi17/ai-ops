package dev.lanshi.aiops.interfaces.http;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import dev.lanshi.aiops.application.identity.UserService;
import dev.lanshi.aiops.application.incident.IncidentService;
import dev.lanshi.aiops.application.jobs.JobService;
import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.integrations.ai.AiPolicyService;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import dev.lanshi.aiops.infrastructure.persistence.Database;
import dev.lanshi.aiops.infrastructure.persistence.IdentityRepository;
import dev.lanshi.aiops.infrastructure.persistence.IncidentRepository;
import dev.lanshi.aiops.infrastructure.security.PasswordHasher;
import java.nio.charset.StandardCharsets;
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

class AdminSessionWebTest {

    private static final String TOKEN = "test-api-token";
    private static final String PASSWORD = "correct horse battery staple";
    private static final String PASSWORD_HASH =
        "scrypt$16384$8$1$MDEyMzQ1Njc4OWFiY2RlZg$"
            + "tjK03tRvEjqCcPwmgtddMkgjlXrk8U_b9rIvfeBMKCcxlckVogBtTKwjk3CpCcSQhX0X2CBkh7x8-hWN0EaASQ";

    @TempDir
    Path tempDir;

    private Settings settings;
    private Database database;
    private JsonCodec codec;
    private UserService userService;
    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        settings = Settings.fromEnv(Map.of(
            "AIOPS_DATABASE_URL",
            "sqlite:///" + tempDir.resolve("admin.db"),
            "AIOPS_API_TOKEN",
            TOKEN,
            "AIOPS_ADMIN_USERNAME",
            "test-admin",
            "AIOPS_ADMIN_PASSWORD_HASH",
            PASSWORD_HASH,
            "AIOPS_ADMIN_DISPLAY_NAME",
            "Test Admin"
        ));
        database = Database.open(settings);
        database.initializeSchema(settings);
        var mapper = JsonMapper.builder()
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .disable(DateTimeFeature.WRITE_DATES_AS_TIMESTAMPS)
            .build();
        codec = new JsonCodec(mapper);
        var identityRepository = new IdentityRepository(database, codec);
        userService = new UserService(database, identityRepository);
        userService.ensureAdminAccount(
            "test-admin",
            PASSWORD_HASH,
            "Test Admin"
        );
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
            result.getResponse().getContentAsString(StandardCharsets.UTF_8)
        );
    }

    private String login() throws Exception {
        var response = mockMvc.perform(post("/api/v1/auth/login")
            .contentType(MediaType.APPLICATION_JSON)
            .content(
                "{\"username\":\"test-admin\",\"password\":\"" + PASSWORD + "\"}"
            ))
            .andExpect(status().isOk())
            .andReturn();
        var setCookie = response.getResponse().getHeader("Set-Cookie");
        return setCookie.substring(
            setCookie.indexOf('=') + 1,
            setCookie.indexOf(';')
        );
    }

    private static String cookieHeader(String token) {
        return "aiops_admin_session=" + token;
    }

    @Test
    void loginLogoutCookieActorBindingAndAudit() throws Exception {
        mockMvc.perform(post("/api/v1/auth/login")
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"username":"test-admin","password":"wrong-password"}
                """))
            .andExpect(status().isUnauthorized())
            .andExpect(jsonPath("$.code").value("UNAUTHENTICATED"))
            .andExpect(header().doesNotExist("Set-Cookie"));

        var loginResult = mockMvc.perform(post("/api/v1/auth/login")
            .contentType(MediaType.APPLICATION_JSON)
            .content(
                "{\"username\":\"test-admin\",\"password\":\"" + PASSWORD + "\"}"
            ))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.username").value("test-admin"))
            .andExpect(jsonPath("$.role").value("admin"))
            .andExpect(jsonPath("$.auth_method").value("admin_session"))
            .andExpect(jsonPath("$.display_name").value("Test Admin"))
            .andReturn();
        var setCookie = loginResult.getResponse().getHeader("Set-Cookie");
        assertThat(setCookie)
            .contains("aiops_admin_session=")
            .contains("HttpOnly")
            .contains("SameSite=lax")
            .contains("Path=/")
            .contains("Max-Age=28800");
        var bodyText = loginResult.getResponse()
            .getContentAsString(StandardCharsets.UTF_8);
        assertThat(bodyText)
            .doesNotContain(PASSWORD)
            .doesNotContain(PASSWORD_HASH);
        var rawCookie = setCookie.substring(
            setCookie.indexOf('=') + 1,
            setCookie.indexOf(';')
        );
        assertThat(rawCookie).startsWith("aiops_sid_");
        var cookie = cookieHeader(rawCookie);

        mockMvc.perform(get("/api/v1/auth/whoami").header("Cookie", cookie))
            .andExpect(status().isOk())
            .andExpect(header().string("Cache-Control", "no-store"))
            .andExpect(jsonPath("$.auth_method").value("admin_session"));
        mockMvc.perform(get("/api/v1/incidents").header("Cookie", cookie))
            .andExpect(status().isOk());

        var incident = read(mockMvc.perform(post("/api/v1/incidents")
            .header("Cookie", cookie)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"source":"alertmanager","service":"svc","target":"host-a",
                 "severity":"high","fingerprint":"fp-admin-session"}
                """))
            .andExpect(status().isCreated())
            .andReturn());
        var incidentId = (String) incident.get("incident_id");
        mockMvc.perform(post("/api/v1/incidents/{id}/ack", incidentId)
            .header("Cookie", cookie)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"request_id\":\"ack-spoof\",\"operator\":\"someone-else\"}"))
            .andExpect(status().isForbidden());
        mockMvc.perform(post("/api/v1/incidents/{id}/ack", incidentId)
            .header("Cookie", cookie)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"request_id\":\"ack-admin-session\",\"note\":\"session actor\"}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.event.operator").value("test-admin"));

        var users = read(mockMvc.perform(get("/api/v1/users")
            .header("Cookie", cookie))
            .andExpect(status().isOk())
            .andReturn());
        var userText = String.valueOf(users);
        assertThat(userText)
            .contains("test-admin")
            .doesNotContain("password_hash")
            .doesNotContain(PASSWORD)
            .doesNotContain(PASSWORD_HASH);

        var audit = read(mockMvc.perform(get("/api/v1/audit/platform")
            .header("Cookie", cookie))
            .andExpect(status().isOk())
            .andReturn());
        var actions = ((java.util.List<Map<String, Object>>) audit.get("items"))
            .stream()
            .map(item -> item.get("action"))
            .toList();
        assertThat(actions).contains("admin_bootstrapped", "admin_login");
        assertThat(String.valueOf(audit))
            .doesNotContain(PASSWORD)
            .doesNotContain(rawCookie);
        var passwords = database.jdbc().queryForList(
            "SELECT password_hash FROM users"
        );
        assertThat(String.valueOf(passwords)).contains("scrypt$");
        var sessions = database.jdbc().queryForList(
            "SELECT session_hash FROM user_sessions"
        );
        assertThat(String.valueOf(sessions)).doesNotContain(rawCookie);
        assertThat(String.valueOf(sessions)).doesNotContain(PASSWORD);

        mockMvc.perform(post("/api/v1/auth/logout").header("Cookie", cookie))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.ok").value(true))
            .andExpect(header().string(
                "Set-Cookie",
                org.hamcrest.Matchers.containsString("Max-Age=0")
            ));
        mockMvc.perform(get("/api/v1/auth/whoami").header("Cookie", cookie))
            .andExpect(status().isUnauthorized());
        var auditAfter = read(mockMvc.perform(get("/api/v1/audit/platform")
            .header("Authorization", "Bearer " + TOKEN))
            .andExpect(status().isOk())
            .andReturn());
        var actionsAfter = ((java.util.List<Map<String, Object>>) auditAfter.get("items"))
            .stream()
            .map(item -> item.get("action"))
            .toList();
        assertThat(actionsAfter).contains("admin_logout");
    }

    @Test
    void sessionExpiryInactiveNonAdminAndPasswordSyncRevoke() throws Exception {
        var rawCookie = login();
        database.jdbc().update(
            "UPDATE user_sessions SET expires_at = ? WHERE revoked_at IS NULL",
            "2000-01-01T00:00:00.000000Z"
        );
        mockMvc.perform(get("/api/v1/auth/whoami")
            .header("Cookie", cookieHeader(rawCookie)))
            .andExpect(status().isUnauthorized());

        var second = login();
        database.jdbc().update(
            "UPDATE users SET active = ? WHERE username = ?",
            false,
            "test-admin"
        );
        mockMvc.perform(get("/api/v1/auth/whoami")
            .header("Cookie", cookieHeader(second)))
            .andExpect(status().isUnauthorized());
        mockMvc.perform(post("/api/v1/auth/login")
            .contentType(MediaType.APPLICATION_JSON)
            .content(
                "{\"username\":\"test-admin\",\"password\":\"" + PASSWORD + "\"}"
            ))
            .andExpect(status().isUnauthorized());
        database.jdbc().update(
            "UPDATE users SET active = ?, role = ? WHERE username = ?",
            true,
            "viewer",
            "test-admin"
        );
        mockMvc.perform(post("/api/v1/auth/login")
            .contentType(MediaType.APPLICATION_JSON)
            .content(
                "{\"username\":\"test-admin\",\"password\":\"" + PASSWORD + "\"}"
            ))
            .andExpect(status().isUnauthorized());
        database.jdbc().update(
            "UPDATE users SET role = ? WHERE username = ?",
            "admin",
            "test-admin"
        );

        var third = login();
        var newPassword = "a-new-admin-password";
        var newHash = PasswordHasher.hashPassword(
            newPassword,
            "fedcba9876543210".getBytes(StandardCharsets.UTF_8)
        );
        userService.ensureAdminAccount("test-admin", newHash, "Test Admin");
        mockMvc.perform(get("/api/v1/auth/whoami")
            .header("Cookie", cookieHeader(third)))
            .andExpect(status().isUnauthorized());
        mockMvc.perform(post("/api/v1/auth/login")
            .contentType(MediaType.APPLICATION_JSON)
            .content(
                "{\"username\":\"test-admin\",\"password\":\"" + PASSWORD + "\"}"
            ))
            .andExpect(status().isUnauthorized());
        mockMvc.perform(post("/api/v1/auth/login")
            .contentType(MediaType.APPLICATION_JSON)
            .content(
                "{\"username\":\"test-admin\",\"password\":\"" + newPassword + "\"}"
            ))
            .andExpect(status().isOk());
        var revoked = database.jdbc().queryForObject(
            "SELECT COUNT(*) FROM user_sessions WHERE revoked_at IS NOT NULL",
            Integer.class
        );
        assertThat(revoked).isGreaterThanOrEqualTo(1);
    }
}
