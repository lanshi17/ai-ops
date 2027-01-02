package dev.lanshi.aiops.interfaces.http;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import dev.lanshi.aiops.contracts.ValidationException;
import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.persistence.Database;
import java.nio.file.Path;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.json.JsonMapper;

class HealthAndErrorWebTest {

    @TempDir
    Path tempDir;

    private Settings settings;
    private Database database;
    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        settings = Settings.fromEnv(Map.of(
            "AIOPS_DATABASE_URL",
            "sqlite:///" + tempDir.resolve("web.db"),
            "AIOPS_MAX_REQUEST_BYTES",
            "1024"
        ));
        database = Database.open(settings);
        database.initializeSchema(settings);
        var mapper = JsonMapper.builder().build();
        mockMvc = MockMvcBuilders.standaloneSetup(
            new HealthController(database),
            new RootController(),
            new TestErrorsController()
        )
            .setControllerAdvice(new ApiExceptionHandler())
            .addFilters(new RequestIdFilter(settings, mapper))
            .build();
    }

    @AfterEach
    void tearDown() {
        database.close();
    }

    @Test
    void healthReturnsPythonCompatibleBodyAndRequestId() throws Exception {
        var result = mockMvc.perform(get("/health"))
            .andExpect(status().isOk())
            .andExpect(header().exists("X-Request-ID"))
            .andExpect(jsonPath("$.status").value("ok"))
            .andExpect(jsonPath("$.service").value("aiops-incident-api"))
            .andExpect(jsonPath("$.version").value("0.1.0"))
            .andExpect(jsonPath("$.database").value("ok"))
            .andReturn();
        assertThat(result.getResponse().getHeader("X-Request-ID"))
            .matches("req-[0-9a-f]{16}");
    }

    @Test
    void suppliedRequestIdIsTrimmedAndEchoed() throws Exception {
        mockMvc.perform(get("/health").header("X-Request-ID", " client-req-1 "))
            .andExpect(status().isOk())
            .andExpect(header().string("X-Request-ID", "client-req-1"));
        mockMvc.perform(get("/health").header("X-Request-ID", "bad\nvalue"))
            .andExpect(status().isOk())
            .andExpect(header().string(
                "X-Request-ID",
                org.hamcrest.Matchers.matchesPattern("req-[0-9a-f]{16}")
            ));
    }

    @Test
    void oversizedContentLengthReturns413Envelope() throws Exception {
        mockMvc.perform(get("/health").header("Content-Length", "1025"))
            .andExpect(status().isPayloadTooLarge())
            .andExpect(header().exists("X-Request-ID"))
            .andExpect(jsonPath("$.code").value("REQUEST_TOO_LARGE"))
            .andExpect(jsonPath("$.message").value(
                "Request body exceeds configured limit"
            ))
            .andExpect(jsonPath("$.details.max_bytes").value(1024))
            .andExpect(jsonPath("$.request_id").isNotEmpty());
    }

    @Test
    void apiErrorsUseStableEnvelopeAndAuthHeader() throws Exception {
        mockMvc.perform(get("/test/unauthenticated"))
            .andExpect(status().isUnauthorized())
            .andExpect(header().string("WWW-Authenticate", "Bearer"))
            .andExpect(header().exists("X-Request-ID"))
            .andExpect(jsonPath("$.code").value("UNAUTHENTICATED"))
            .andExpect(jsonPath("$.message").value("Missing or invalid API token"))
            .andExpect(jsonPath("$.request_id").isNotEmpty());
    }

    @Test
    void validationErrorsExposeDetailsList() throws Exception {
        mockMvc.perform(get("/test/validation"))
            .andExpect(status().isUnprocessableContent())
            .andExpect(jsonPath("$.code").value("VALIDATION_ERROR"))
            .andExpect(jsonPath("$.message").value("Request validation failed"))
            .andExpect(jsonPath("$.details.errors[0].path").value("source"))
            .andExpect(jsonPath("$.details.errors[0].type").value("value_error"));
    }

    @Test
    void unhandledErrorsDoNotLeakDetails() throws Exception {
        var result = mockMvc.perform(get("/test/boom"))
            .andExpect(status().isInternalServerError())
            .andExpect(jsonPath("$.code").value("INTERNAL_ERROR"))
            .andExpect(jsonPath("$.message").value("Internal server error"))
            .andReturn();
        assertThat(result.getResponse().getContentAsString())
            .doesNotContain("secret-detail");
    }

    @Test
    void rootRedirectsToDashboardWith307() throws Exception {
        mockMvc.perform(get("/"))
            .andExpect(status().isTemporaryRedirect())
            .andExpect(header().string("Location", "/dashboard/"));
    }

    @RestController
    static final class TestErrorsController {

        @GetMapping("/test/unauthenticated")
        void unauthenticated() {
            throw new ApiError(
                ErrorCode.UNAUTHENTICATED,
                "Missing or invalid API token"
            );
        }

        @GetMapping("/test/validation")
        void validation() {
            throw new ValidationException("source", "invalid", "value_error");
        }

        @GetMapping("/test/boom")
        void boom() {
            throw new IllegalStateException("secret-detail");
        }
    }
}
