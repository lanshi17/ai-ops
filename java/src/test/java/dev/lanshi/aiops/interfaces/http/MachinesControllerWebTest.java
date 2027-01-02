package dev.lanshi.aiops.interfaces.http;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import dev.lanshi.aiops.application.identity.UserService;
import dev.lanshi.aiops.application.machines.MachineService;
import dev.lanshi.aiops.domain.time.Timestamps;
import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import dev.lanshi.aiops.infrastructure.persistence.Database;
import dev.lanshi.aiops.infrastructure.persistence.IdentityRepository;
import dev.lanshi.aiops.infrastructure.persistence.MachineRepository;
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

class MachinesControllerWebTest {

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
            "sqlite:///" + tempDir.resolve("machines.db"),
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
        var machineRepository = new MachineRepository(database, codec);
        var machineService = new MachineService(
            database,
            machineRepository,
            identityRepository,
            settings,
            codec
        );
        var authenticator = new RequestAuthenticator(settings, userService);
        mockMvc = MockMvcBuilders.standaloneSetup(
            new IdentityController(settings, authenticator, userService),
            new MachinesController(authenticator, machineService, settings),
            new PlatformAuditController(authenticator, userService)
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

    private Map<String, Object> createMachine(
        String machineId,
        String extraJson
    ) throws Exception {
        var extra = extraJson == null || extraJson.isEmpty() ? "" : "," + extraJson;
        return read(mockMvc.perform(post("/api/v1/machines")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content(
                "{\"machine_id\":\"%s\",\"address\":\"%s.example.invalid\",\"transport\":\"ssh\"%s}"
                    .formatted(machineId, machineId, extra)
            ))
            .andExpect(status().isOk())
            .andReturn());
    }

    @Test
    void createListPaginationSearchFiltersAndStatus() throws Exception {
        var createdA = createMachine("host-a", null);
        assertThat(createdA.get("machine_id")).isEqualTo("host-a");
        assertThat(createdA.get("name")).isEqualTo("host-a");
        assertThat(createdA.get("status")).isEqualTo("registered");
        assertThat(createdA.get("registered_via")).isEqualTo("api");
        assertThat(createdA.get("audit_event_id")).isNotNull();
        assertThat(((Map<?, ?>) createdA.get("machine")).get("machine_id"))
            .isEqualTo("host-a");
        createMachine("host-b", null);
        createMachine("host-c", null);

        mockMvc.perform(get("/api/v1/machines")
            .param("limit", "2")
            .param("offset", "0")
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.total").value(3))
            .andExpect(jsonPath("$.limit").value(2))
            .andExpect(jsonPath("$.offset").value(0))
            .andExpect(jsonPath("$.items[0].machine_id").value("host-a"))
            .andExpect(jsonPath("$.items[1].machine_id").value("host-b"))
            .andExpect(jsonPath("$.machines.length()").value(2));
        mockMvc.perform(get("/api/v1/machines")
            .param("limit", "2")
            .param("offset", "2")
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.total").value(3))
            .andExpect(jsonPath("$.items[0].machine_id").value("host-c"));
        mockMvc.perform(get("/api/v1/machines")
            .param("limit", "0")
            .header("Authorization", AUTH))
            .andExpect(status().isUnprocessableContent());
        mockMvc.perform(get("/api/v1/machines")
            .param("offset", "-1")
            .header("Authorization", AUTH))
            .andExpect(status().isUnprocessableContent());

        createMachine(
            "gpu-online",
            "\"name\":\"GPU Render Host\",\"environment\":\"production\","
                + "\"tags\":[\"gpu\",\"render\"],\"aliases\":[\"render-node\"]"
        );
        createMachine(
            "dev-local",
            "\"name\":\"Local Dev\",\"transport\":\"local\","
                + "\"environment\":\"staging\",\"tags\":[\"dev\"]"
        );
        createMachine(
            "old-offline",
            "\"name\":\"Old SSH\",\"enabled\":false"
        );
        createMachine("offline-node", "\"name\":\"Offline Node\"");
        mockMvc.perform(post("/api/v1/machines/gpu-online/heartbeat")
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.heartbeat").value(true))
            .andExpect(jsonPath("$.status").value("online"));
        mockMvc.perform(post("/api/v1/machines/offline-node/heartbeat")
            .header("Authorization", AUTH))
            .andExpect(status().isOk());
        database.jdbc().update(
            "UPDATE machines SET last_seen_at = ? WHERE machine_id = ?",
            Timestamps.isoformatZ(Instant.now().minusSeconds(1000)),
            "offline-node"
        );

        assertThat(ids(Map.of("q", "render-node")))
            .containsExactly("gpu-online");
        assertThat(ids(Map.of("q", "gpu render")))
            .containsExactly("gpu-online");
        assertThat(ids(Map.of("q", "staging")))
            .containsExactly("dev-local");
        assertThat(ids(Map.of("status", "online")))
            .containsExactly("gpu-online");
        assertThat(ids(Map.of("status", "offline")))
            .containsExactly("offline-node");
        assertThat(ids(Map.of("status", "registered")))
            .contains("host-a", "host-b", "host-c", "dev-local");
        assertThat(ids(Map.of("status", "disabled")))
            .containsExactly("old-offline");
        assertThat(ids(Map.of(
            "q", "gpu",
            "status", "online",
            "environment", "production",
            "transport", "ssh"
        ))).containsExactly("gpu-online");
        assertThat(ids(Map.of("status", "registered",
            "environment", "staging", "transport", "local")))
            .containsExactly("dev-local");
        assertThat(ids(Map.of("q", "missing-machine"))).isEmpty();
        mockMvc.perform(get("/api/v1/machines")
            .param("status", "unknown")
            .header("Authorization", AUTH))
            .andExpect(status().isUnprocessableContent())
            .andExpect(jsonPath("$.code").value("VALIDATION_ERROR"));
        mockMvc.perform(get("/api/v1/machines")
            .param("q", "x".repeat(201))
            .header("Authorization", AUTH))
            .andExpect(status().isUnprocessableContent());
    }

    @Test
    void updateConflictIdempotencyAndMachineScope() throws Exception {
        createMachine("host-x", null);
        createMachine("host-y", null);
        mockMvc.perform(patch("/api/v1/machines/host-x")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"name\":\"Host X Renamed\",\"enabled\":false}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.name").value("Host X Renamed"))
            .andExpect(jsonPath("$.enabled").value(false))
            .andExpect(jsonPath("$.status").value("disabled"))
            .andExpect(jsonPath("$.idempotent").value(false))
            .andExpect(jsonPath("$.audit_event_id").isNotEmpty());
        mockMvc.perform(patch("/api/v1/machines/host-x")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"name\":\"Host X Renamed\",\"enabled\":false}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.idempotent").value(true));
        mockMvc.perform(patch("/api/v1/machines/host-x")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"address\":\"host-y.example.invalid\"}"))
            .andExpect(status().isConflict())
            .andExpect(jsonPath("$.code").value("CONFLICT"));
        mockMvc.perform(post("/api/v1/machines")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"machine_id":"host-bad-alias","address":"bad.example.invalid",
                 "transport":"ssh","aliases":["-bad"]}
                """))
            .andExpect(status().isUnprocessableContent())
            .andExpect(jsonPath("$.code").value("VALIDATION_ERROR"));
        mockMvc.perform(post("/api/v1/machines")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"machine_id":"host-local","transport":"local"}
                """))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.address").value("localhost"));

        var user = read(mockMvc.perform(post("/api/v1/users")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"username":"page-viewer","role":"viewer",
                 "machine_scope":["host-y"]}
                """))
            .andExpect(status().isOk())
            .andReturn());
        var token = (String) read(mockMvc.perform(post(
            "/api/v1/users/{id}/tokens",
            user.get("user_id")
        )
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"label\":\"pagination\"}"))
            .andExpect(status().isOk())
            .andReturn()).get("token");
        var scoped = "Bearer " + token;
        mockMvc.perform(get("/api/v1/machines")
            .param("limit", "1")
            .header("Authorization", scoped))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.total").value(1))
            .andExpect(jsonPath("$.items[0].machine_id").value("host-y"));
        mockMvc.perform(get("/api/v1/machines/host-x")
            .header("Authorization", scoped))
            .andExpect(status().isForbidden())
            .andExpect(jsonPath("$.code").value("FORBIDDEN"));
        mockMvc.perform(post("/api/v1/machines/host-x/heartbeat")
            .header("Authorization", scoped))
            .andExpect(status().isForbidden());
    }

    private java.util.List<String> ids(Map<String, String> params) throws Exception {
        var request = get("/api/v1/machines").header("Authorization", AUTH);
        for (var entry : params.entrySet()) {
            request = request.param(entry.getKey(), entry.getValue());
        }
        var result = read(mockMvc.perform(request).andExpect(status().isOk()).andReturn());
        @SuppressWarnings("unchecked")
        var items = (java.util.List<Map<String, Object>>) result.get("items");
        return items.stream()
            .map(item -> (String) item.get("machine_id"))
            .toList();
    }

    @Test
    void machineResourcesUploadIdempotencyRateListingAndAudit()
        throws Exception {
        createMachine("host-res", null);
        mockMvc.perform(post("/api/v1/machines/host-res/resources")
            .contentType(MediaType.APPLICATION_JSON)
            .content(resourcePayload("2026-12-28T08:00:00Z", 12.5, 25.0, 1000, 2000)))
            .andExpect(status().isUnauthorized());

        var first = read(mockMvc.perform(post("/api/v1/machines/host-res/resources")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content(resourcePayload("2026-12-28T08:00:00Z", 12.5, 25.0, 1000, 2000)))
            .andExpect(status().isCreated())
            .andExpect(jsonPath("$.idempotent").value(false))
            .andExpect(jsonPath("$.snapshot_id").isNumber())
            .andExpect(jsonPath("$.gpu.count").value(1))
            .andExpect(jsonPath("$.cpu_usage_percent").value(12.5))
            .andExpect(jsonPath("$.audit_event_id").isNumber())
            .andReturn());
        assertThat((Integer) first.get("snapshot_id")).isPositive();

        mockMvc.perform(post("/api/v1/machines/host-res/resources")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content(resourcePayload("2026-12-28T08:00:00Z", 12.5, 25.0, 1000, 2000)))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.idempotent").value(true));

        mockMvc.perform(post("/api/v1/machines/host-res/resources")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content(resourcePayload("2026-12-28T08:00:10Z", 55.0, 75.0, 11000, 12000)))
            .andExpect(status().isCreated())
            .andExpect(jsonPath("$.network_rate.rx_bytes_per_sec").value(1000.0))
            .andExpect(jsonPath("$.network_rate.tx_bytes_per_sec").value(1000.0));

        mockMvc.perform(get("/api/v1/machines/host-res/resources")
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.available").value(true))
            .andExpect(jsonPath("$.total").value(2))
            .andExpect(jsonPath("$.latest.cpu_usage_percent").value(55.0))
            .andExpect(jsonPath("$.latest.gpu.avg_utilization_percent").value(75.0))
            .andExpect(jsonPath("$.latest.gpu.avg_memory_usage_percent").value(25.0))
            .andExpect(jsonPath("$.items.length()").value(2))
            .andExpect(jsonPath("$.snapshots.length()").value(2));
        mockMvc.perform(get("/api/v1/machines/host-res/resources")
            .param("limit", "1")
            .param("offset", "1")
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.items.length()").value(1))
            .andExpect(jsonPath("$.total").value(2));
        mockMvc.perform(get("/api/v1/machines/host-res/resources")
            .param("limit", "0")
            .header("Authorization", AUTH))
            .andExpect(status().isUnprocessableContent());

        mockMvc.perform(get("/api/v1/audit/platform")
            .param("action", "machine_resources_reported")
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.total").value(2));

        mockMvc.perform(post("/api/v1/machines/host-res/resources")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content(
                resourcePayload("2026-12-28T08:01:00Z", 1.0, 1.0, 1, 1)
                    .replace("\"name\": \"eth0\"", "\"name\": \"bad name;\"")
            ))
            .andExpect(status().isUnprocessableContent())
            .andExpect(jsonPath("$.code").value("VALIDATION_ERROR"));
    }

    private static String resourcePayload(
        String collectedAt,
        double cpu,
        double gpuUtil,
        long rxBytes,
        long txBytes
    ) {
        return """
            {
              "schema_version": 1,
              "collected_at": "%s",
              "source": "ssh",
              "hostname": "monitor-host",
              "os": "Linux",
              "kernel": "Linux 6.8",
              "cpu": {"usage_percent": %s, "load_1": 0.5, "load_5": 0.4,
                      "load_15": 0.3, "cores": 8},
              "memory": {"total_bytes": 17179869184, "used_bytes": 8589934592,
                         "available_bytes": 8589934592, "usage_percent": 50.0,
                         "swap_total_bytes": 2147483648, "swap_used_bytes": 0,
                         "swap_usage_percent": 0},
              "disk": {"mount_point": "/", "total_bytes": 107374182400,
                       "used_bytes": 42949672960, "available_bytes": 64424509440,
                       "usage_percent": 40.0},
              "gpu": {"available": true, "count": 1,
                      "devices": [{"index": 0, "name": "NVIDIA Test GPU",
                                   "memory_total_mb": 16384, "memory_used_mb": 4096,
                                   "utilization_percent": %s, "temperature_c": 42.5}]},
              "network": {"interfaces": [{"name": "eth0", "rx_bytes": %d,
                            "tx_bytes": %d, "rx_packets": 10, "tx_packets": 20,
                            "rx_errors": 0, "tx_errors": 0}],
                          "rx_bytes_total": %d, "tx_bytes_total": %d},
              "uptime_seconds": 3600.5
            }
            """.formatted(
            collectedAt,
            cpu,
            gpuUtil,
            rxBytes,
            txBytes,
            rxBytes,
            txBytes
        );
    }
}
