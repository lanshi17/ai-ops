package dev.lanshi.aiops.interfaces.http;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import dev.lanshi.aiops.application.identity.UserService;
import dev.lanshi.aiops.application.incident.IncidentService;
import dev.lanshi.aiops.application.jobs.JobService;
import dev.lanshi.aiops.application.machines.MachineService;
import dev.lanshi.aiops.application.network.NetworkSecurityService;
import dev.lanshi.aiops.infrastructure.integrations.ai.AiPolicyService;
import dev.lanshi.aiops.infrastructure.persistence.IncidentRepository;
import dev.lanshi.aiops.domain.time.Timestamps;
import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import dev.lanshi.aiops.infrastructure.persistence.Database;
import dev.lanshi.aiops.infrastructure.persistence.IdentityRepository;
import dev.lanshi.aiops.infrastructure.persistence.MachineRepository;
import dev.lanshi.aiops.infrastructure.persistence.NetworkSecurityRepository;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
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

class NetworkAttacksControllerWebTest {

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
            "sqlite:///" + tempDir.resolve("network-attacks.db"),
            "AIOPS_API_TOKEN",
            TOKEN,
            "AIOPS_WEBHOOK_TOKEN",
            "test-webhook-token"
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
        var networkService = new NetworkSecurityService(
            database,
            new NetworkSecurityRepository(database, codec),
            machineRepository,
            identityRepository
        );
        var incidentRepository = new IncidentRepository(database, codec);
        var incidentService = new IncidentService(
            database,
            incidentRepository,
            settings,
            new JobService(database, incidentRepository, settings),
            new AiPolicyService(settings)
        );
        var authenticator = new RequestAuthenticator(settings, userService);
        mockMvc = MockMvcBuilders.standaloneSetup(
            new IdentityController(settings, authenticator, userService),
            new MachinesController(authenticator, machineService, settings),
            new NetworkAttacksController(
                settings,
                authenticator,
                networkService,
                incidentService,
                codec
            ),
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

    private void registerMachine(String machineId) throws Exception {
        mockMvc.perform(post("/api/v1/machines")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content(
                "{\"machine_id\":\"%s\",\"name\":\"%s\","
                    .formatted(machineId, machineId)
                    + "\"address\":\"" + machineId
                    + ".example.invalid\",\"transport\":\"ssh\"}"
            ))
            .andExpect(status().isOk());
    }

    private static String attackReport(boolean duplicateDay, boolean invalid) {
        var now = Timestamps.utcNow();
        var today = LocalDate.now(ZoneOffset.UTC);
        var previous = today.minusDays(1);
        var blockedToday = invalid ? 9 : 5;
        var previousDay = duplicateDay ? today : previous;
        return """
            {
              "schema_version": 1,
              "collected_at": "%s",
              "source": "ssh",
              "window_days": 7,
              "daily": [
                {"day": "%s", "attempts": 5, "blocked": %d,
                 "unique_sources": 2, "unique_blocked_sources": 2,
                 "top_sources": [{"ip": "203.0.113.10", "count": 3},
                                 {"ip": "198.51.100.7", "count": 2}],
                 "source_ips": ["203.0.113.10", "198.51.100.7"],
                 "by_type": {"ufw_block": 4, "ssh_auth_failure": 1},
                 "by_sensor": {"ufw": 4, "sshd": 1},
                 "by_action": {"block": 4, "rejected": 1}},
                {"day": "%s", "attempts": 2, "blocked": 2,
                 "unique_sources": 1, "unique_blocked_sources": 1,
                 "top_sources": [{"ip": "203.0.113.10", "count": 2}],
                 "source_ips": ["203.0.113.10"],
                 "by_type": {"ufw_block": 2},
                 "by_sensor": {"ufw": 2},
                 "by_action": {"block": 2}}
              ],
              "events": [
                {"external_id": "collector:host-a:%s:ufw:203.0.113.10",
                 "sensor": "ufw", "event_type": "ufw_block",
                 "severity": "high", "action": "blocked",
                 "src_ip": "203.0.113.10", "occurred_at": "%s",
                 "occurrences": 3,
                 "details": {"day": "%s", "aggregated": true}}
              ]
            }
            """.formatted(
            Timestamps.isoformatZ(now),
            today,
            blockedToday,
            previousDay,
            today,
            Timestamps.isoformatZ(now),
            today
        );
    }

    @Test
    void attackReportIngestionAggregationEventsAndScope() throws Exception {
        registerMachine("host-a");
        registerMachine("host-b");
        mockMvc.perform(post("/api/v1/machines/host-a/network-attacks")
            .contentType(MediaType.APPLICATION_JSON)
            .content(attackReport(false, false)))
            .andExpect(status().isUnauthorized());

        mockMvc.perform(post("/api/v1/machines/host-a/network-attacks")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content(attackReport(false, false)))
            .andExpect(status().isCreated())
            .andExpect(jsonPath("$.daily_created").value(2))
            .andExpect(jsonPath("$.events_created").value(1))
            .andExpect(jsonPath("$.totals.blocked").value(7));
        mockMvc.perform(post("/api/v1/machines/host-a/network-attacks")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content(attackReport(false, false)))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.daily_updated").value(2))
            .andExpect(jsonPath("$.events_updated").value(1))
            .andExpect(jsonPath("$.totals.blocked").value(7));

        mockMvc.perform(get("/api/v1/network-security/events")
            .param("sensor", "ufw")
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.total").value(1))
            .andExpect(jsonPath("$.items[0].status").value("mitigated"))
            .andExpect(jsonPath("$.items[0].occurrences").value(3))
            .andExpect(jsonPath("$.items[0].machine_id").value("host-a"))
            .andExpect(jsonPath("$.items[0].details.aggregated").value(true));

        var daily = read(mockMvc.perform(get("/api/v1/network-security/attacks")
            .param("days", "7")
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.totals.attempts").value(7))
            .andExpect(jsonPath("$.totals.blocked").value(7))
            .andExpect(jsonPath("$.today.attempts").value(5))
            .andExpect(jsonPath("$.today.blocked").value(5))
            .andExpect(jsonPath("$.today.unique_sources").value(2))
            .andExpect(jsonPath("$.daily.length()").value(7))
            .andExpect(jsonPath("$.top_sources[0].label").value("203.0.113.10"))
            .andExpect(jsonPath("$.top_sources[0].count").value(5))
            .andExpect(jsonPath("$.top_event_types[0].label").value("ufw_block"))
            .andExpect(jsonPath("$.top_event_types[0].count").value(6))
            .andExpect(jsonPath("$.machines[0].machine_id").value("host-a"))
            .andReturn());
        assertThat(((Map<?, ?>) daily.get("scope")).get("restricted"))
            .isEqualTo(false);

        mockMvc.perform(get("/api/v1/machines/host-a/network-attacks")
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.totals.blocked").value(7));

        mockMvc.perform(post("/api/v1/machines/host-a/network-attacks")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content(attackReport(false, true)))
            .andExpect(status().isUnprocessableContent())
            .andExpect(jsonPath("$.code").value("VALIDATION_ERROR"));
        mockMvc.perform(post("/api/v1/machines/host-a/network-attacks")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content(attackReport(true, false)))
            .andExpect(status().isUnprocessableContent())
            .andExpect(jsonPath("$.code").value("VALIDATION_ERROR"));

        var user = read(mockMvc.perform(post("/api/v1/users")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"username":"attack-op","role":"operator",
                 "machine_scope":["host-a"]}
                """))
            .andExpect(status().isOk())
            .andReturn());
        var token = (String) read(mockMvc.perform(post(
            "/api/v1/users/{id}/tokens",
            user.get("user_id")
        )
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"label\":\"attack-scope\"}"))
            .andExpect(status().isOk())
            .andReturn()).get("token");
        var scoped = "Bearer " + token;
        mockMvc.perform(get("/api/v1/network-security/attacks")
            .header("Authorization", scoped))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.totals.blocked").value(7))
            .andExpect(jsonPath("$.scope.restricted").value(true));
        mockMvc.perform(get("/api/v1/machines/host-b/network-attacks")
            .header("Authorization", scoped))
            .andExpect(status().isForbidden());
        mockMvc.perform(post("/api/v1/machines/host-b/network-attacks")
            .header("Authorization", scoped)
            .contentType(MediaType.APPLICATION_JSON)
            .content(attackReport(false, false)))
            .andExpect(status().isForbidden());
    }

    @Test
    void manualEventIngestDuplicateStatusTransitionsScopeAndIncidentLink()
        throws Exception {
        registerMachine("host-a");
        registerMachine("host-b");
        var user = read(mockMvc.perform(post("/api/v1/users")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"username":"ns-op","role":"operator","machine_scope":["host-a"]}
                """))
            .andExpect(status().isOk())
            .andReturn());
        var viewer = read(mockMvc.perform(post("/api/v1/users")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"username":"ns-viewer","role":"viewer","machine_scope":["host-a"]}
                """))
            .andExpect(status().isOk())
            .andReturn());
        var opToken = (String) read(mockMvc.perform(post(
            "/api/v1/users/{id}/tokens",
            user.get("user_id")
        )
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"label\":\"ns-op\"}"))
            .andExpect(status().isOk())
            .andReturn()).get("token");
        var viewerToken = (String) read(mockMvc.perform(post(
            "/api/v1/users/{id}/tokens",
            viewer.get("user_id")
        )
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"label\":\"ns-viewer\"}"))
            .andExpect(status().isOk())
            .andReturn()).get("token");
        var op = "Bearer " + opToken;
        var viewerAuth = "Bearer " + viewerToken;
        var manualEvent = """
            {"sensor":"manual","event_type":"port_scan","severity":"medium",
             "src_ip":"203.0.113.10","dst_ip":"10.0.0.5","dst_port":22,
             "protocol":"tcp","action":"detected","external_id":"scope-a",
             "machine_id":"host-a","details":{"api_key":"secret"}}
            """;
        mockMvc.perform(post("/api/v1/network-security/events")
            .header("Authorization", op)
            .contentType(MediaType.APPLICATION_JSON)
            .content(manualEvent.replace("\"machine_id\":\"host-a\",", "")))
            .andExpect(status().isForbidden());
        mockMvc.perform(post("/api/v1/network-security/events")
            .header("Authorization", op)
            .contentType(MediaType.APPLICATION_JSON)
            .content(manualEvent.replace("host-a", "host-b")))
            .andExpect(status().isForbidden());
        var created = read(mockMvc.perform(post("/api/v1/network-security/events")
            .header("Authorization", op)
            .contentType(MediaType.APPLICATION_JSON)
            .content(manualEvent))
            .andExpect(status().isCreated())
            .andExpect(jsonPath("$.created").value(true))
            .andExpect(jsonPath("$.event.status").value("open"))
            .andExpect(jsonPath("$.event.details.api_key").value("[REDACTED]"))
            .andReturn());
        assertThat(String.valueOf(created)).doesNotContain("secret\"");
        var eventId = (String) created.get("event_id");
        mockMvc.perform(post("/api/v1/network-security/events")
            .header("Authorization", op)
            .contentType(MediaType.APPLICATION_JSON)
            .content(manualEvent))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.created").value(false))
            .andExpect(jsonPath("$.duplicate").value(true))
            .andExpect(jsonPath("$.deduplicated").value(true))
            .andExpect(jsonPath("$.event.occurrences").value(2));
        var other = read(mockMvc.perform(post("/api/v1/network-security/events")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"sensor":"manual","event_type":"port_scan","severity":"medium",
                 "src_ip":"203.0.113.11","dst_ip":"10.0.0.5","dst_port":22,
                 "protocol":"tcp","action":"detected","external_id":"scope-b",
                 "machine_id":"host-b"}
                """))
            .andExpect(status().isCreated())
            .andReturn());
        var otherId = (String) other.get("event_id");
        mockMvc.perform(get("/api/v1/network-security/events/{id}", eventId)
            .header("Authorization", viewerAuth))
            .andExpect(status().isOk());
        mockMvc.perform(get("/api/v1/network-security/events/{id}", otherId)
            .header("Authorization", viewerAuth))
            .andExpect(status().isForbidden())
            .andExpect(jsonPath("$.details.event_id").value(otherId));
        mockMvc.perform(get("/api/v1/network-security/events")
            .header("Authorization", viewerAuth))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.total").value(1))
            .andExpect(jsonPath("$.items[0].event_id").value(eventId));
        mockMvc.perform(get("/api/v1/network-security/events")
            .param("machine_id", "host-b")
            .header("Authorization", viewerAuth))
            .andExpect(status().isForbidden());

        mockMvc.perform(post("/api/v1/network-security/events/{id}/status", eventId)
            .header("Authorization", viewerAuth)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"status\":\"acknowledged\"}"))
            .andExpect(status().isForbidden());
        mockMvc.perform(post("/api/v1/network-security/events/{id}/status", eventId)
            .header("Authorization", op)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"status":"acknowledged","note":"confirming attack source"}
                """))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("acknowledged"))
            .andExpect(jsonPath("$.previous_status").value("open"))
            .andExpect(jsonPath("$.acknowledged_by").value("ns-op"))
            .andExpect(jsonPath("$.status_note").value("confirming attack source"))
            .andExpect(jsonPath("$.idempotent").value(false));
        mockMvc.perform(post("/api/v1/network-security/events/{id}/status", eventId)
            .header("Authorization", op)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"status\":\"acknowledged\"}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.idempotent").value(true));
        mockMvc.perform(post("/api/v1/network-security/events/{id}/status", eventId)
            .header("Authorization", op)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"status\":\"open\"}"))
            .andExpect(status().isUnprocessableContent());
        mockMvc.perform(post("/api/v1/network-security/events/{id}/status", eventId)
            .header("Authorization", op)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"status\":\"mitigated\"}"))
            .andExpect(status().isOk());
        mockMvc.perform(post("/api/v1/network-security/events/{id}/status", eventId)
            .header("Authorization", op)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"status\":\"closed\"}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.closed_at").isNotEmpty());
        mockMvc.perform(post("/api/v1/network-security/events/{id}/status", eventId)
            .header("Authorization", op)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"status\":\"false_positive\"}"))
            .andExpect(status().isConflict())
            .andExpect(jsonPath("$.code").value("INVALID_STATE_TRANSITION"));

        mockMvc.perform(get("/api/v1/audit/platform")
            .param("action", "network_security_event_status_changed")
            .param("resource_type", "network_security_event")
            .param("resource_id", eventId)
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.total").value(3))
            .andExpect(jsonPath("$.items[0].actor").value("ns-op"));
        mockMvc.perform(get("/api/v1/audit/platform")
            .param("action", "network_security_event_ingested")
            .param("resource_id", eventId)
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.total").value(1));

        var high = read(mockMvc.perform(post("/api/v1/network-security/events")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"sensor":"manual","event_type":"malware_c2","severity":"high",
                 "src_ip":"203.0.113.99","dst_port":443,"action":"detected",
                 "external_id":"high-1","machine_id":"host-a"}
                """))
            .andExpect(status().isCreated())
            .andExpect(jsonPath("$.incident_created").value(true))
            .andExpect(jsonPath("$.incident_id").isNotEmpty())
            .andReturn());
        var incidentId = (String) high.get("incident_id");
        mockMvc.perform(get("/api/v1/incidents/{id}", incidentId)
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.source").value("network-security"))
            .andExpect(jsonPath("$.machine_id").value("host-a"))
            .andExpect(jsonPath("$.severity").value("high"))
            .andExpect(jsonPath("$.alert.event_id").isNotEmpty())
            .andExpect(jsonPath("$.alert.labels.src_ip").value("203.0.113.99"));
    }

    @Test
    void blocklistCreateListApproveRevokeExpiryAndAudit() throws Exception {
        var operator = read(mockMvc.perform(post("/api/v1/users")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"username\":\"block-op\",\"role\":\"operator\"}"))
            .andExpect(status().isOk())
            .andReturn());
        var viewer = read(mockMvc.perform(post("/api/v1/users")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"username\":\"block-viewer\",\"role\":\"viewer\"}"))
            .andExpect(status().isOk())
            .andReturn());
        var op = "Bearer " + read(mockMvc.perform(post(
            "/api/v1/users/{id}/tokens",
            operator.get("user_id")
        )
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"label\":\"block-op\"}"))
            .andExpect(status().isOk())
            .andReturn()).get("token");
        var viewerAuth = "Bearer " + read(mockMvc.perform(post(
            "/api/v1/users/{id}/tokens",
            viewer.get("user_id")
        )
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"label\":\"block-viewer\"}"))
            .andExpect(status().isOk())
            .andReturn()).get("token");
        var expires = Timestamps.isoformatZ(Instant.now().plusSeconds(86400));
        var created = read(mockMvc.perform(post("/api/v1/network-security/blocklist")
            .header("Authorization", op)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"indicator":"203.0.113.10","reason":"repeated port scan",
                 "expires_at":"%s"}
                """.formatted(expires)))
            .andExpect(status().isCreated())
            .andExpect(jsonPath("$.indicator").value("203.0.113.10"))
            .andExpect(jsonPath("$.indicator_type").value("ip"))
            .andExpect(jsonPath("$.status").value("proposed"))
            .andExpect(jsonPath("$.effective_status").value("proposed"))
            .andExpect(jsonPath("$.created_by").value("block-op"))
            .andExpect(jsonPath("$.approved_by").doesNotExist())
            .andExpect(jsonPath("$.enforcement").value(
                "requires_registered_action_job"
            ))
            .andReturn());
        var ruleId = (String) created.get("rule_id");
        mockMvc.perform(post("/api/v1/network-security/blocklist")
            .header("Authorization", op)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"indicator\":\"203.0.113.10\",\"reason\":\"duplicate\"}"))
            .andExpect(status().isConflict());
        mockMvc.perform(post("/api/v1/network-security/blocklist")
            .header("Authorization", viewerAuth)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"indicator":"203.0.113.11","reason":"viewer forbidden"}
                """))
            .andExpect(status().isForbidden());
        mockMvc.perform(post(
            "/api/v1/network-security/blocklist/{id}/approve",
            ruleId
        ).header("Authorization", op))
            .andExpect(status().isForbidden());
        mockMvc.perform(post(
            "/api/v1/network-security/blocklist/{id}/approve",
            ruleId
        ).header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("active"))
            .andExpect(jsonPath("$.effective_status").value("active"))
            .andExpect(jsonPath("$.approved_by").value("service"))
            .andExpect(jsonPath("$.approved_at").isNotEmpty())
            .andExpect(jsonPath("$.idempotent").value(false));
        mockMvc.perform(post(
            "/api/v1/network-security/blocklist/{id}/approve",
            ruleId
        ).header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.idempotent").value(true));
        mockMvc.perform(post(
            "/api/v1/network-security/blocklist/{id}/revoke",
            ruleId
        ).header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("revoked"))
            .andExpect(jsonPath("$.effective_status").value("revoked"))
            .andExpect(jsonPath("$.revoked_by").value("service"))
            .andExpect(jsonPath("$.idempotent").value(false));
        mockMvc.perform(post(
            "/api/v1/network-security/blocklist/{id}/revoke",
            ruleId
        ).header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.idempotent").value(true));
        mockMvc.perform(post(
            "/api/v1/network-security/blocklist/{id}/approve",
            ruleId
        ).header("Authorization", AUTH))
            .andExpect(status().isConflict())
            .andExpect(jsonPath("$.code").value("INVALID_STATE_TRANSITION"));

        var audit = read(mockMvc.perform(get("/api/v1/audit/platform")
            .param("resource_type", "network_block_rule")
            .param("resource_id", ruleId)
            .param("limit", "20")
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andReturn());
        var auditItems = (java.util.List<Map<String, Object>>) audit.get("items");
        assertThat(auditItems.stream().map(item -> item.get("action")).toList())
            .containsExactlyInAnyOrder(
                "network_block_rule_created",
                "network_block_rule_approved",
                "network_block_rule_revoked"
            );
        assertThat(auditItems.stream().map(item -> item.get("actor")).toList())
            .containsExactlyInAnyOrder("block-op", "service", "service");

        var past = Timestamps.isoformatZ(Instant.now().minusSeconds(60));
        var invalidPayloads = java.util.List.of(
            "{\"indicator\":\"0.0.0.0/0\",\"reason\":\"too broad\"}",
            "{\"indicator\":\"not-an-ip\",\"reason\":\"invalid\"}",
            "{\"indicator\":\"198.51.100.10\",\"reason\":\"past expiry\","
                + "\"expires_at\":\"" + past + "\"}",
            "{\"indicator\":\"198.51.100.11\",\"reason\":\"   \"}",
            "{\"indicator\":\"198.51.100.12\",\"reason\":\"missing event\","
                + "\"source_event_id\":\"NSE-MISSING\"}"
        );
        for (int index = 0; index < invalidPayloads.size(); index++) {
            int expected = index == invalidPayloads.size() - 1 ? 404 : 422;
            mockMvc.perform(post("/api/v1/network-security/blocklist")
                .header("Authorization", op)
                .contentType(MediaType.APPLICATION_JSON)
                .content(invalidPayloads.get(index)))
                .andExpect(status().is(expected));
        }

        var recreated = read(mockMvc.perform(post("/api/v1/network-security/blocklist")
            .header("Authorization", op)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"indicator":"203.0.113.10","reason":"new evidence"}
                """))
            .andExpect(status().isCreated())
            .andReturn());
        assertThat(recreated.get("rule_id")).isNotEqualTo(ruleId);

        var expiring = read(mockMvc.perform(post("/api/v1/network-security/blocklist")
            .header("Authorization", op)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"indicator":"198.51.100.0/24","reason":"expiry test",
                 "expires_at":"%s"}
                """.formatted(Timestamps.isoformatZ(Instant.now().plusSeconds(3600)))))
            .andExpect(status().isCreated())
            .andExpect(jsonPath("$.indicator_type").value("cidr"))
            .andReturn());
        var expiringId = (String) expiring.get("rule_id");
        mockMvc.perform(post(
            "/api/v1/network-security/blocklist/{id}/approve",
            expiringId
        ).header("Authorization", AUTH))
            .andExpect(status().isOk());
        var pending = read(mockMvc.perform(post("/api/v1/network-security/blocklist")
            .header("Authorization", op)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"indicator":"192.0.2.0/24","reason":"pending expiry",
                 "expires_at":"%s"}
                """.formatted(Timestamps.isoformatZ(Instant.now().plusSeconds(3600)))))
            .andExpect(status().isCreated())
            .andReturn());
        var pendingId = (String) pending.get("rule_id");
        database.jdbc().update(
            "UPDATE network_block_rules SET expires_at = ? "
                + "WHERE rule_id IN (?, ?)",
            Timestamps.isoformatZ(Instant.now().minusSeconds(5)),
            expiringId,
            pendingId
        );
        var expiredList = read(mockMvc.perform(get("/api/v1/network-security/blocklist")
            .param("status", "expired")
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andReturn());
        var expiredItems = (java.util.List<Map<String, Object>>) expiredList.get("items");
        var expiredIds = expiredItems.stream()
            .map(item -> String.valueOf(item.get("rule_id")))
            .toList();
        assertThat(expiredIds).contains(expiringId, pendingId);
        assertThat(expiredItems).allMatch(item ->
            "expired".equals(item.get("effective_status"))
        );
        var activeList = read(mockMvc.perform(get("/api/v1/network-security/blocklist")
            .param("status", "active")
            .header("Authorization", AUTH))
            .andReturn());
        var activeIds = ((java.util.List<Map<String, Object>>) activeList.get("items"))
            .stream()
            .map(item -> String.valueOf(item.get("rule_id")))
            .toList();
        assertThat(activeIds).doesNotContain(expiringId);
        mockMvc.perform(post(
            "/api/v1/network-security/blocklist/{id}/approve",
            pendingId
        ).header("Authorization", AUTH))
            .andExpect(status().isConflict())
            .andExpect(jsonPath("$.code").value("INVALID_STATE_TRANSITION"));
        mockMvc.perform(get("/api/v1/network-security/blocklist")
            .param("status", "invalid")
            .header("Authorization", AUTH))
            .andExpect(status().isUnprocessableContent());
        mockMvc.perform(get(
            "/api/v1/network-security/blocklist/{id}",
            expiringId
        ).header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.effective_status").value("expired"));
        mockMvc.perform(get("/api/v1/network-security/blocklist")
            .param("limit", "1")
            .param("offset", "1")
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.limit").value(1))
            .andExpect(jsonPath("$.offset").value(1))
            .andExpect(jsonPath("$.items.length()").value(1));
    }

    @Test
    void networkSecurityWebhookValidationDedupAndIncidentFlow() throws Exception {
        registerMachine("edge-1");
        var webhookHeaders = Map.of(
            "X-AIOPS-Webhook-Token", "test-webhook-token",
            "Content-Type", "application/json"
        );
        mockMvc.perform(post("/api/v1/webhooks/network-security")
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"schema_version":1,"sensor":"waf","events":[{"event_type":"probe","severity":"low"}]}
                """))
            .andExpect(status().isUnauthorized());
        mockMvc.perform(post("/api/v1/webhooks/network-security")
            .header("X-AIOPS-Webhook-Token", "test-webhook-token")
            .contentType(MediaType.APPLICATION_JSON)
            .content("{not-json"))
            .andExpect(status().isBadRequest())
            .andExpect(jsonPath("$.code").value("WEBHOOK_INVALID"));
        mockMvc.perform(post("/api/v1/webhooks/network-security")
            .header("X-AIOPS-Webhook-Token", "test-webhook-token")
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"schema_version":1,"sensor":"waf","events":[],"unexpected":true}
                """))
            .andExpect(status().isBadRequest())
            .andExpect(jsonPath("$.code").value("WEBHOOK_INVALID"));
        mockMvc.perform(post("/api/v1/webhooks/network-security")
            .header("X-AIOPS-Webhook-Token", "test-webhook-token")
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"schema_version":1,"sensor":"waf","events":[
                  {"event_type":"probe","severity":"high","src_ip":"999.1.1.1"}]}
                """))
            .andExpect(status().isBadRequest())
            .andExpect(jsonPath("$.code").value("WEBHOOK_INVALID"));

        var validPayload = """
            {"schema_version":1,"sensor":"firewall","events":[
              {"external_id":"evt-1","event_type":"port_scan","severity":"high",
               "src_ip":"203.0.113.10","dst_ip":"10.0.0.5","dst_port":6379,
               "protocol":"tcp","action":"blocked","machine_id":"edge-1",
               "rule_id":"rule-1","occurred_at":"2026-12-27T08:00:00Z",
               "details":{"password":"s3cr3t"}},
              {"external_id":"evt-2","event_type":"brute_force",
               "severity":"medium","src_ip":"198.51.100.7","dst_port":22,
               "occurred_at":"2026-12-27T08:01:00Z"}
            ]}
            """;
        var created = read(mockMvc.perform(post("/api/v1/webhooks/network-security")
            .header("X-AIOPS-Webhook-Token", "test-webhook-token")
            .contentType(MediaType.APPLICATION_JSON)
            .content(validPayload))
            .andExpect(status().isCreated())
            .andExpect(jsonPath("$.source").value("network-security"))
            .andExpect(jsonPath("$.normalized").value(2))
            .andExpect(jsonPath("$.created").value(2))
            .andExpect(jsonPath("$.deduplicated").value(0))
            .andExpect(jsonPath("$.incidents_created").value(1))
            .andExpect(jsonPath("$.events[0].created").value(true))
            .andExpect(jsonPath("$.events[0].duplicate").value(false))
            .andExpect(jsonPath("$.events[0].event.source").value("webhook"))
            .andExpect(jsonPath("$.events[0].event.details.password").value("[REDACTED]"))
            .andExpect(jsonPath("$.events[0].event.occurrences").value(1))
            .andExpect(jsonPath("$.events[0].incident_created").value(true))
            .andExpect(jsonPath("$.events[1].incident_id").doesNotExist())
            .andExpect(jsonPath("$.events[1].incident_created").value(false))
            .andReturn());
        assertThat(String.valueOf(created)).doesNotContain("s3cr3t");
        @SuppressWarnings("unchecked")
        var firstEvent = ((java.util.List<Map<String, Object>>) created.get("events"))
            .get(0);
        var eventId = (String) firstEvent.get("event_id");
        var incidentId = (String) firstEvent.get("incident_id");
        mockMvc.perform(get("/api/v1/incidents/{id}", incidentId)
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.source").value("network-security"))
            .andExpect(jsonPath("$.machine_id").value("edge-1"))
            .andExpect(jsonPath("$.severity").value("high"))
            .andExpect(jsonPath("$.alert.event_id").value(eventId));

        mockMvc.perform(post("/api/v1/webhooks/network-security")
            .header("X-AIOPS-Webhook-Token", "test-webhook-token")
            .contentType(MediaType.APPLICATION_JSON)
            .content(validPayload))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.created").value(0))
            .andExpect(jsonPath("$.deduplicated").value(2))
            .andExpect(jsonPath("$.incidents_created").value(0))
            .andExpect(jsonPath("$.events[0].duplicate").value(true))
            .andExpect(jsonPath("$.events[0].event.occurrences").value(2))
            .andExpect(jsonPath("$.events[0].event.event_id").value(eventId))
            .andExpect(jsonPath("$.events[0].incident_id").value(incidentId))
            .andExpect(jsonPath("$.events[1].event.occurrences").value(2));
    }

    private static Map<String, Object> inventoryReport(
        String machineId,
        List<Map<String, Object>> ports,
        List<Map<String, Object>> services,
        List<Map<String, Object>> certificates,
        List<Map<String, Object>> firewallRules
    ) {
        var report = new LinkedHashMap<String, Object>();
        report.put("schema_version", 1);
        report.put("machine_id", machineId);
        report.put("generated_at", "2026-12-27T08:00:00Z");
        report.put("manifest", null);
        report.put("policy", null);
        report.put("policy_rule_count", 0);
        report.put("roots", List.of());
        report.put("counts", Map.of("scanned", 1));
        report.put("policy_categories", Map.of());
        report.put("unreadable_policy_categories", Map.of());
        report.put("manifest_scripts", List.of());
        report.put("duplicate_groups", List.of());
        report.put("scripts", List.of());
        report.put("unreadable", List.of());
        report.put("action_catalog", List.of());
        report.put("ok", true);
        report.put("inventory_ok", true);
        report.put("runtime_ok", null);
        report.put("runtime_bindings", null);
        report.put("secret_ok", null);
        report.put("secret_scan", null);
        report.put("listening_ports", ports);
        report.put("services", services);
        report.put("certificates", certificates);
        report.put("containers", List.of());
        report.put("dependencies", List.of());
        report.put("firewall_rules", firewallRules);
        return report;
    }

    @Test
    void exposureFindingsFirewallAndDrift() throws Exception {
        registerMachine("net-host");
        var now = Timestamps.utcNow();
        var first = inventoryReport(
            "net-host",
            List.of(
                Map.of(
                    "port", 6379,
                    "address", "0.0.0.0",
                    "protocol", "tcp",
                    "process", "redis"
                ),
                Map.of(
                    "port", 22,
                    "address", "127.0.0.1",
                    "protocol", "tcp",
                    "process", "sshd"
                ),
                Map.of(
                    "port", 443,
                    "address", "0.0.0.0",
                    "protocol", "tcp",
                    "process", "nginx"
                )
            ),
            List.of(Map.of("name", "redis", "version", "7")),
            List.of(
                Map.of(
                    "name", "api",
                    "expires_at",
                    Timestamps.isoformatZ(now.plusSeconds(10 * 86400L))
                ),
                Map.of(
                    "name", "old",
                    "expires_at",
                    Timestamps.isoformatZ(now.minusSeconds(86400))
                )
            ),
            List.of(
                Map.of(
                    "name", "allow-any-ssh",
                    "action", "allow",
                    "source", "0.0.0.0/0",
                    "port", 22,
                    "protocol", "tcp"
                ),
                Map.of(
                    "name", "allow-all",
                    "action", "allow",
                    "source", "any",
                    "port", "any"
                ),
                Map.of(
                    "name", "deny-all",
                    "action", "deny",
                    "source", "0.0.0.0/0",
                    "port", "any"
                ),
                Map.of(
                    "name", "allow-https",
                    "action", "allow",
                    "source", "0.0.0.0/0",
                    "port", 443,
                    "protocol", "tcp"
                )
            )
        );
        mockMvc.perform(post("/api/v1/machines/net-host/inventory")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content(codec.write(first)))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.inventory.firewall_rules[0].name").value(
                "allow-any-ssh"
            ));

        mockMvc.perform(get("/api/v1/network-security/exposure")
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.total").value(1))
            .andExpect(jsonPath("$.items[0].machine_id").value("net-host"))
            .andExpect(jsonPath("$.items[0].counts.listening_ports").value(3))
            .andExpect(jsonPath("$.items[0].counts.services").value(1))
            .andExpect(jsonPath("$.items[0].counts.certificates").value(2))
            .andExpect(jsonPath("$.items[0].counts.firewall_rules").value(4))
            .andExpect(jsonPath("$.items[0].finding_counts.total").value(5))
            .andExpect(jsonPath("$.items[0].finding_counts.high_risk").value(4));
        mockMvc.perform(get("/api/v1/network-security/exposure/net-host")
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.available").value(true))
            .andExpect(jsonPath("$.sections.firewall_rules.length()").value(4))
            .andExpect(jsonPath("$.findings.length()").value(5));
        mockMvc.perform(get("/api/v1/network-security/findings")
            .param("severity", "critical")
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.total").value(3));
        mockMvc.perform(get("/api/v1/network-security/findings")
            .param("kind", "firewall_allow_all")
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.total").value(1))
            .andExpect(jsonPath("$.items[0].machine_id").value("net-host"));
        mockMvc.perform(get("/api/v1/network-security/findings")
            .param("machine_id", "net-host")
            .param("limit", "2")
            .param("offset", "0")
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.total").value(5))
            .andExpect(jsonPath("$.items.length()").value(2))
            .andExpect(jsonPath("$.items[0].severity").value("critical"));
        mockMvc.perform(get("/api/v1/network-security/findings")
            .param("machine_id", "missing-machine")
            .header("Authorization", AUTH))
            .andExpect(status().isNotFound());

        mockMvc.perform(get("/api/v1/network-security/machines/net-host/drift")
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.available").value(false))
            .andExpect(jsonPath("$.drift").value(false));

        var second = inventoryReport(
            "net-host",
            List.of(
                Map.of(
                    "port", 8081,
                    "address", "0.0.0.0",
                    "protocol", "tcp",
                    "process", "alt-http"
                )
            ),
            List.of(Map.of("name", "alt-http", "version", "1")),
            List.of(
                Map.of(
                    "name", "api",
                    "expires_at",
                    Timestamps.isoformatZ(now.plusSeconds(60 * 86400L))
                )
            ),
            List.of(
                Map.of(
                    "name", "allow-any-redis",
                    "action", "allow",
                    "source", "any",
                    "port", 6379,
                    "protocol", "tcp"
                )
            )
        );
        second.put("network_firewall_rules", second.remove("firewall_rules"));
        mockMvc.perform(post("/api/v1/machines/net-host/inventory")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content(codec.write(second)))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.inventory.network_firewall_rules[0].name")
                .value("allow-any-redis"));
        mockMvc.perform(get("/api/v1/network-security/machines/net-host/drift")
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.available").value(true))
            .andExpect(jsonPath("$.drift").value(true))
            .andExpect(jsonPath("$.network_drift").value(true))
            .andExpect(jsonPath("$.sections.firewall_rules.drift").value(true))
            .andExpect(jsonPath("$.sections.firewall_rules.added[0].name").value(
                "allow-any-redis"
            ))
            .andExpect(jsonPath("$.sections.listening_ports.added[0].port").value(
                8081
            ));
        @SuppressWarnings("unchecked")
        var drift = read(mockMvc.perform(get(
            "/api/v1/network-security/machines/net-host/drift"
        ).header("Authorization", AUTH)).andReturn());
        @SuppressWarnings("unchecked")
        var sections = (Map<String, Map<String, Object>>) drift.get("sections");
        @SuppressWarnings("unchecked")
        var removed = (List<Map<String, Object>>) sections.get("firewall_rules")
            .get("removed");
        assertThat(removed.stream().map(item -> item.get("name")).toList())
            .contains("allow-all");
    }

    @Test
    void overviewAggregatesEventsBlocklistFindingsAndAttacksWithScope()
        throws Exception {
        registerMachine("host-a");
        registerMachine("host-b");
        var now = Timestamps.utcNow();
        var reportA = inventoryReport(
            "host-a",
            List.of(Map.of("port", 6379, "address", "0.0.0.0", "protocol", "tcp")),
            List.of(),
            List.of(
                Map.of(
                    "name", "expired",
                    "expires_at", Timestamps.isoformatZ(now.minusSeconds(2 * 86400L))
                )
            ),
            List.of()
        );
        var reportB = inventoryReport(
            "host-b",
            List.of(),
            List.of(),
            List.of(),
            List.of(
                Map.of(
                    "name", "allow-all",
                    "action", "allow",
                    "source", "any",
                    "port", "any"
                )
            )
        );
        for (var entry : Map.of("host-a", reportA, "host-b", reportB).entrySet()) {
            mockMvc.perform(post(
                "/api/v1/machines/{id}/inventory",
                entry.getKey()
            )
                .header("Authorization", AUTH)
                .contentType(MediaType.APPLICATION_JSON)
                .content(codec.write(entry.getValue())))
                .andExpect(status().isOk());
        }
        mockMvc.perform(post("/api/v1/network-security/events")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"sensor":"manual","event_type":"port_scan","severity":"high",
                 "src_ip":"203.0.113.10","dst_ip":"10.0.0.5","dst_port":22,
                 "protocol":"tcp","action":"detected","external_id":"overview-a",
                 "machine_id":"host-a"}
                """))
            .andExpect(status().isCreated());
        mockMvc.perform(post("/api/v1/network-security/events")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"sensor":"manual","event_type":"port_scan","severity":"medium",
                 "src_ip":"203.0.113.10","dst_ip":"10.0.0.5","dst_port":22,
                 "protocol":"tcp","action":"detected","external_id":"overview-b",
                 "machine_id":"host-b"}
                """))
            .andExpect(status().isCreated());
        mockMvc.perform(post("/api/v1/network-security/blocklist")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"indicator":"203.0.113.77","reason":"overview test"}
                """))
            .andExpect(status().isCreated());

        var admin = read(mockMvc.perform(get("/api/v1/network-security/overview")
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.scope.restricted").value(false))
            .andExpect(jsonPath("$.status").value("critical"))
            .andExpect(jsonPath("$.events.total").value(2))
            .andExpect(jsonPath("$.events.active").value(2))
            .andExpect(jsonPath("$.events.high_risk_active").value(1))
            .andExpect(jsonPath("$.events.by_status.open").value(2))
            .andExpect(jsonPath("$.events.by_severity.high").value(1))
            .andExpect(jsonPath("$.events.trend.length()").value(7))
            .andExpect(jsonPath("$.events.top_sources[0].label").value("203.0.113.10"))
            .andExpect(jsonPath("$.events.top_sources[0].count").value(2))
            .andExpect(jsonPath("$.events.top_event_types[0].label").value("port_scan"))
            .andExpect(jsonPath("$.events.top_event_types[0].count").value(2))
            .andExpect(jsonPath("$.blocklist.total").value(1))
            .andExpect(jsonPath("$.blocklist.proposed").value(1))
            .andExpect(jsonPath("$.exposure.machines_total").value(2))
            .andExpect(jsonPath("$.exposure.machines_with_inventory").value(2))
            .andExpect(jsonPath("$.exposure.findings_total").value(3))
            .andExpect(jsonPath("$.exposure.high_risk_findings").value(3))
            .andReturn());
        assertThat(((Map<?, ?>) admin.get("attacks")).get("window_days"))
            .isEqualTo(7);

        var viewer = read(mockMvc.perform(post("/api/v1/users")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"username":"scope-viewer","role":"viewer",
                 "machine_scope":["host-a"]}
                """))
            .andExpect(status().isOk())
            .andReturn());
        var token = (String) read(mockMvc.perform(post(
            "/api/v1/users/{id}/tokens",
            viewer.get("user_id")
        )
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"label\":\"scope\"}"))
            .andExpect(status().isOk())
            .andReturn()).get("token");
        var scoped = "Bearer " + token;
        mockMvc.perform(get("/api/v1/network-security/overview")
            .header("Authorization", scoped))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.scope.restricted").value(true))
            .andExpect(jsonPath("$.scope.machine_ids[0]").value("host-a"))
            .andExpect(jsonPath("$.events.total").value(1))
            .andExpect(jsonPath("$.events.high_risk_active").value(1))
            .andExpect(jsonPath("$.exposure.machines_total").value(1))
            .andExpect(jsonPath("$.exposure.machines_with_inventory").value(1))
            .andExpect(jsonPath("$.exposure.findings_total").value(2));
        mockMvc.perform(get("/api/v1/network-security/exposure")
            .header("Authorization", scoped))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.total").value(1))
            .andExpect(jsonPath("$.items[0].machine_id").value("host-a"));
        mockMvc.perform(get("/api/v1/network-security/findings")
            .header("Authorization", scoped))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.total").value(2));
        mockMvc.perform(get("/api/v1/network-security/exposure/host-b")
            .header("Authorization", scoped))
            .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/v1/network-security/machines/host-b/drift")
            .header("Authorization", scoped))
            .andExpect(status().isForbidden());
    }
}
