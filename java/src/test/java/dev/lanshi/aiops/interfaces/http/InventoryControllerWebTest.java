package dev.lanshi.aiops.interfaces.http;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import dev.lanshi.aiops.application.identity.UserService;
import dev.lanshi.aiops.application.machines.MachineService;
import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import dev.lanshi.aiops.infrastructure.persistence.Database;
import dev.lanshi.aiops.infrastructure.persistence.IdentityRepository;
import dev.lanshi.aiops.infrastructure.persistence.MachineRepository;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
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

class InventoryControllerWebTest {

    private static final String TOKEN = "test-api-token";
    private static final String AUTH = "Bearer " + TOKEN;

    @TempDir
    Path tempDir;

    private Settings settings;
    private Database database;
    private JsonCodec codec;
    private MockMvc mockMvc;

    private static JsonMapper newMapper() {
        return JsonMapper.builder()
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .disable(DateTimeFeature.WRITE_DATES_AS_TIMESTAMPS)
            .build();
    }

    private static MockMvc buildMockMvc(
        Settings currentSettings,
        Database currentDatabase,
        JsonCodec currentCodec,
        JsonMapper currentMapper
    ) {
        var identityRepository = new IdentityRepository(
            currentDatabase,
            currentCodec
        );
        var userService = new UserService(currentDatabase, identityRepository);
        var machineService = new MachineService(
            currentDatabase,
            new MachineRepository(currentDatabase, currentCodec),
            identityRepository,
            currentSettings,
            currentCodec
        );
        var authenticator = new RequestAuthenticator(
            currentSettings,
            userService
        );
        return MockMvcBuilders.standaloneSetup(
            new IdentityController(currentSettings, authenticator, userService),
            new MachinesController(
                authenticator,
                machineService,
                currentSettings
            ),
            new PlatformAuditController(authenticator, userService)
        )
            .setControllerAdvice(new ApiExceptionHandler())
            .setMessageConverters(
                new JacksonJsonHttpMessageConverter(currentMapper)
            )
            .addFilters(
                new RequestIdFilter(currentSettings, currentMapper)
            )
            .build();
    }

    @BeforeEach
    void setUp() {
        settings = Settings.fromEnv(Map.of(
            "AIOPS_DATABASE_URL",
            "sqlite:///" + tempDir.resolve("inventory.db"),
            "AIOPS_API_TOKEN",
            TOKEN
        ));
        database = Database.open(settings);
        database.initializeSchema(settings);
        var mapper = newMapper();
        codec = new JsonCodec(mapper);
        mockMvc = buildMockMvc(settings, database, codec, mapper);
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
            .content("""
                {"machine_id":"%s","address":"%s.example.invalid","transport":"ssh"}
                """.formatted(machineId, machineId)))
            .andExpect(status().isOk());
    }

    private Map<String, Object> report(
        String machineId,
        int scanned,
        int managed,
        boolean withGap
    ) {
        var generatedAt = withGap
            ? "2026-12-22T14:20:00Z"
            : "2026-12-22T14:25:00Z";
        var runtime = new LinkedHashMap<String, Object>();
        runtime.put("schema_version", 1);
        runtime.put("generated_at", generatedAt);
        runtime.put("inventory", "machine:" + machineId);
        runtime.put("references_count", withGap ? 1 : 0);
        runtime.put(
            "classification_counts",
            withGap ? Map.of("missing_path", 1) : Map.of()
        );
        runtime.put(
            "uncovered_references",
            withGap
                ? List.of(
                    Map.of(
                        "source_type", "systemd",
                        "unit", "/etc/systemd/system/gap.service",
                        "directive", "ExecStart",
                        "script_path_candidate", "/home/ops/private-gap.sh",
                        "inventory_classification", "missing_path"
                    )
                )
                : List.of()
        );
        runtime.put("references", List.of());
        runtime.put("ok", !withGap);
        var secret = new LinkedHashMap<String, Object>();
        secret.put("schema_version", 1);
        secret.put("generated_at", generatedAt);
        secret.put("scanned_files", scanned);
        secret.put("findings_count", withGap ? 1 : 0);
        secret.put(
            "findings",
            withGap
                ? List.of(
                    Map.of(
                        "path", "/home/ops/secret-holder.sh",
                        "line", 2,
                        "kind", "sensitive_assignment",
                        "key", "api_token",
                        "severity", "high",
                        "fingerprint", "secret-scan-" + "a".repeat(24)
                    )
                )
                : List.of()
        );
        secret.put("unreadable", List.of());
        secret.put("counts_by_severity", withGap ? Map.of("high", 1) : Map.of());
        secret.put(
            "counts_by_kind",
            withGap ? Map.of("sensitive_assignment", 1) : Map.of()
        );
        secret.put("ok", !withGap);
        List<Map<String, Object>> catalog = List.of();
        if (withGap) {
            var entry = new LinkedHashMap<String, Object>();
            entry.put("name", "test.echo");
            entry.put("description", "echo");
            entry.put("timeout_seconds", 7.0);
            entry.put(
                "retry_policy",
                Map.of(
                    "max_attempts", 1,
                    "backoff_seconds", 0,
                    "decided_by", "stackstorm"
                )
            );
            entry.put("idempotency_key", null);
            entry.put("health_check", false);
            entry.put("risk_level", "low");
            entry.put("requires_human", false);
            entry.put("auto_execute", true);
            entry.put("read_only", true);
            entry.put("deduplicate", false);
            entry.put("targets", null);
            entry.put("category", "test");
            entry.put("source_script", "scripts/echo.sh");
            entry.put("schema", Map.of("type", "object"));
            entry.put("machine_id", machineId);
            entry.put("manifest_reference", "scripts/echo.sh");
            catalog = List.of(entry);
        }
        var counts = new LinkedHashMap<String, Object>();
        counts.put("scanned", scanned);
        counts.put("managed", managed);
        counts.put("ignored", scanned - managed);
        counts.put("duplicate", 0);
        counts.put("unmanaged", withGap ? 1 : 0);
        counts.put("unreadable", withGap ? 1 : 0);
        counts.put("duplicate_groups", withGap ? 1 : 0);
        counts.put("unreviewed_duplicate_groups", 0);
        var unreadable = withGap
            ? List.of(
                Map.of(
                    "path", "/usr/local/bin/send_sms.py",
                    "error", "PermissionError",
                    "policy_category", "root_owned_dependency",
                    "policy_reason", "root-owned dependency"
                )
            )
            : List.of();
        var result = new LinkedHashMap<String, Object>();
        result.put("schema_version", 1);
        result.put("machine_id", machineId);
        result.put("generated_at", generatedAt);
        result.put("manifest", null);
        result.put("policy", null);
        result.put("policy_rule_count", 0);
        result.put("roots", List.of());
        result.put("counts", counts);
        result.put("policy_categories", Map.of());
        result.put(
            "unreadable_policy_categories",
            withGap ? Map.of("root_owned_dependency", 1) : Map.of()
        );
        result.put("manifest_scripts", new ArrayList<>());
        result.put("duplicate_groups", new ArrayList<>());
        result.put("action_catalog", new ArrayList<>(catalog));
        result.put("action_catalog_error", null);
        result.put("scripts", new ArrayList<>());
        result.put("unreadable", new ArrayList<>(unreadable));
        result.put("ok", !withGap);
        result.put("inventory_ok", true);
        result.put("runtime_ok", !withGap);
        result.put("runtime_bindings", runtime);
        result.put("secret_ok", !withGap);
        result.put("secret_scan", secret);
        return result;
    }

    private Map<String, Object> upload(String machineId, Map<String, Object> report)
        throws Exception {
        return read(mockMvc.perform(post(
            "/api/v1/machines/{id}/inventory",
            machineId
        )
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content(codec.write(report)))
            .andExpect(status().isOk())
            .andReturn());
    }

    @Test
    void inventorySnapshotsDiffHistoryAndScope() throws Exception {
        registerMachine("host-snap");
        var first = upload("host-snap", report("host-snap", 2, 1, true));
        var firstSnapshot = ((Number) first.get("snapshot_id")).longValue();
        @SuppressWarnings("unchecked")
        var firstChanges = (Map<String, Object>) first.get("inventory_changes");
        assertThat(firstChanges.get("available")).isEqualTo(false);
        assertThat(firstChanges.get("first_report")).isEqualTo(true);
        assertThat(firstChanges.get("changed")).isEqualTo(false);

        mockMvc.perform(get(
            "/api/v1/machines/host-snap/inventory/snapshots"
        ).header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.total").value(1))
            .andExpect(jsonPath("$.items[0].snapshot_id").value(firstSnapshot))
            .andExpect(jsonPath("$.items[0].counts.scanned").value(2))
            .andExpect(jsonPath("$.items[0].report").doesNotExist());
        mockMvc.perform(get(
            "/api/v1/machines/host-snap/inventory/snapshots/{id}",
            firstSnapshot
        ).header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.inventory.counts.scanned").value(2))
            .andExpect(jsonPath("$.snapshot.report_sha256").isNotEmpty());
        mockMvc.perform(get(
            "/api/v1/machines/host-snap/inventory/snapshots/999999"
        ).header("Authorization", AUTH))
            .andExpect(status().isNotFound());

        var second = upload("host-snap", report("host-snap", 3, 2, false));
        var secondSnapshot = ((Number) second.get("snapshot_id")).longValue();
        assertThat(secondSnapshot).isGreaterThan(firstSnapshot);
        @SuppressWarnings("unchecked")
        var changes = (Map<String, Object>) second.get("inventory_changes");
        assertThat(changes.get("available")).isEqualTo(true);
        assertThat(changes.get("changed")).isEqualTo(true);
        assertThat(changes.get("runtime_ok_changed")).isEqualTo(true);
        assertThat(changes.get("masked_scan_ok_changed")).isEqualTo(true);
        @SuppressWarnings("unchecked")
        var countChanges = (List<Map<String, Object>>) changes.get("counts_changes");
        var countMap = new LinkedHashMap<String, List<Object>>();
        for (var item : countChanges) {
            countMap.put(
                String.valueOf(item.get("key")),
                List.of(item.get("from"), item.get("to"))
            );
        }
        assertThat(countMap.get("scanned")).containsExactly(2, 3);
        assertThat(countMap.get("managed")).containsExactly(1, 2);
        assertThat(countMap.get("unmanaged")).containsExactly(1, 0);
        assertThat(countMap.get("duplicate_groups")).containsExactly(1, 0);
        assertThat(changes).containsKey("scripts_added");

        mockMvc.perform(get(
            "/api/v1/machines/host-snap/inventory/snapshots"
        ).header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.total").value(2))
            .andExpect(jsonPath("$.items[0].snapshot_id").value(secondSnapshot))
            .andExpect(jsonPath("$.items[1].snapshot_id").value(firstSnapshot));
        mockMvc.perform(get(
            "/api/v1/machines/host-snap/inventory/snapshots"
        )
            .param("limit", "1")
            .param("offset", "1")
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.total").value(2))
            .andExpect(jsonPath("$.items[0].snapshot_id").value(firstSnapshot));

        mockMvc.perform(get("/api/v1/machines/host-snap/inventory/diff")
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.available").value(true))
            .andExpect(jsonPath("$.from_snapshot_id").value(firstSnapshot))
            .andExpect(jsonPath("$.to_snapshot_id").value(secondSnapshot))
            .andExpect(jsonPath("$.changes.changed").value(true));
        mockMvc.perform(get("/api/v1/machines/host-snap/inventory/diff")
            .param("from_snapshot_id", String.valueOf(firstSnapshot))
            .param("to_snapshot_id", String.valueOf(secondSnapshot))
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.available").value(true))
            .andExpect(jsonPath("$.changes.changed").value(true));
        mockMvc.perform(get("/api/v1/machines/host-snap/inventory/diff")
            .param("to_snapshot_id", String.valueOf(firstSnapshot))
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.available").value(false))
            .andExpect(jsonPath("$.changes").doesNotExist());
        mockMvc.perform(get("/api/v1/machines/host-snap/inventory/diff")
            .param("from_snapshot_id", "999999")
            .header("Authorization", AUTH))
            .andExpect(status().isNotFound());
        mockMvc.perform(get("/api/v1/machines/host-snap/inventory/snapshots")
            .param("limit", "101")
            .header("Authorization", AUTH))
            .andExpect(status().isUnprocessableContent());
        mockMvc.perform(get("/api/v1/machines/no-snap/inventory/snapshots")
            .header("Authorization", AUTH))
            .andExpect(status().isNotFound());

        var history = read(mockMvc.perform(get(
            "/api/v1/machines/host-snap/inventory/history"
        ).header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andReturn());
        var historyItems = (List<Map<String, Object>>) history.get("items");
        assertThat(historyItems).hasSize(2);
        assertThat(((Map<String, Object>) historyItems.get(0).get("details")))
            .containsKey("inventory_changes");
        assertThat(String.valueOf(history))
            .doesNotContain("/home/ops")
            .doesNotContain("/usr/local/bin");

        var viewer = read(mockMvc.perform(post("/api/v1/users")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"username":"snap-viewer","role":"viewer",
                 "machine_scope":["host-snap"]}
                """))
            .andExpect(status().isOk())
            .andReturn());
        var token = (String) read(mockMvc.perform(post(
            "/api/v1/users/{id}/tokens",
            viewer.get("user_id")
        )
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"label\":\"snap\"}"))
            .andExpect(status().isOk())
            .andReturn()).get("token");
        var viewerAuth = "Bearer " + token;
        mockMvc.perform(get(
            "/api/v1/machines/host-snap/inventory/snapshots"
        ).header("Authorization", viewerAuth))
            .andExpect(status().isOk());
        registerMachine("host-snap-other");
        mockMvc.perform(get(
            "/api/v1/machines/host-snap-other/inventory/snapshots"
        ).header("Authorization", viewerAuth))
            .andExpect(status().isForbidden());
    }

    @Test
    void inventoryDiffDetectsScriptsManifestAndCatalogChanges() throws Exception {
        registerMachine("host-diff");
        var first = report("host-diff", 1, 1, true);
        first.put(
            "scripts",
            List.of(
                Map.of(
                    "path", "/home/ops/old.sh",
                    "status", "managed",
                    "sha256", "a".repeat(64),
                    "duplicate_count", 1
                )
            )
        );
        first.put(
            "manifest_scripts",
            List.of(
                Map.of(
                    "action", "test.echo",
                    "path", "/home/ops/old.sh",
                    "reference", "scripts/old.sh",
                    "status", "ok",
                    "actual_sha256", "a".repeat(64)
                )
            )
        );
        upload("host-diff", first);
        var second = report("host-diff", 2, 1, false);
        second.put(
            "scripts",
            List.of(
                Map.of(
                    "path", "/home/ops/new.sh",
                    "status", "unmanaged",
                    "sha256", "b".repeat(64),
                    "duplicate_count", 1
                ),
                Map.of(
                    "path", "/home/ops/old.sh",
                    "status", "ignored",
                    "policy_category", "out_of_scope",
                    "sha256", "a".repeat(64),
                    "duplicate_count", 1
                )
            )
        );
        second.put(
            "manifest_scripts",
            List.of(
                Map.of(
                    "action", "test.echo",
                    "path", "/home/ops/old.sh",
                    "reference", "scripts/old.sh",
                    "status", "drift",
                    "actual_sha256", "c".repeat(64)
                ),
                Map.of(
                    "action", "test.new",
                    "path", "/home/ops/new.sh",
                    "reference", "scripts/new.sh",
                    "status", "ok",
                    "actual_sha256", "b".repeat(64)
                )
            )
        );
        second.put(
            "action_catalog",
            List.of(
                Map.of(
                    "name", "test.new",
                    "machine_id", "host-diff",
                    "manifest_reference", "scripts/new.sh",
                    "schema", Map.of("type", "object"),
                    "risk_level", "low"
                )
            )
        );
        var result = upload("host-diff", second);
        @SuppressWarnings("unchecked")
        var diff = (Map<String, Object>) result.get("inventory_changes");
        assertThat(diff.get("changed")).isEqualTo(true);
        assertThat(diff.get("scripts_added")).isEqualTo(List.of("/home/ops/new.sh"));
        assertThat(diff.get("scripts_removed")).isEqualTo(List.of());
        @SuppressWarnings("unchecked")
        var statusChanges = (List<Map<String, Object>>) diff.get("scripts_status_changed");
        assertThat(statusChanges).singleElement()
            .extracting(item -> item.get("from"), item -> item.get("to"))
            .containsExactly("managed", "ignored");
        @SuppressWarnings("unchecked")
        var metadataChanges = (List<Map<String, Object>>) diff.get("scripts_metadata_changed");
        assertThat(metadataChanges).singleElement()
            .extracting(item -> item.get("path"))
            .isEqualTo("/home/ops/old.sh");
        @SuppressWarnings("unchecked")
        var manifestChanged = (List<Map<String, Object>>) diff.get("manifest_changed");
        assertThat(manifestChanged).singleElement()
            .extracting(item -> item.get("action"))
            .isEqualTo("test.echo");
        assertThat(diff.get("manifest_added")).isEqualTo(List.of("test.new"));
        assertThat(diff.get("action_catalog_added")).isEqualTo(List.of("test.new"));
    }

    @Test
    void inventoryCollectionsScriptsAndActions() throws Exception {
        registerMachine("host-col");
        var report = report("host-col", 3, 2, true);
        var scripts = new ArrayList<Map<String, Object>>();
        scripts.add(
            Map.of(
                "path", "/usr/local/bin/managed.sh",
                "status", "managed",
                "sha256", "a".repeat(64)
            )
        );
        scripts.add(
            Map.of(
                "path", "/home/ops/readonly.sh",
                "status", "ignored",
                "policy_category", "out_of_scope",
                "sha256", "b".repeat(64)
            )
        );
        report.put("scripts", scripts);
        report.put(
            "duplicate_groups",
            List.of(
                Map.of(
                    "sha256", "a".repeat(64),
                    "paths", List.of("/tools/a.sh", "/tools/b.sh")
                )
            )
        );
        upload("host-col", report);

        mockMvc.perform(get(
            "/api/v1/machines/host-col/inventory/runtime-findings"
        ).header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.kind").value("runtime-findings"))
            .andExpect(jsonPath("$.total").value(1))
            .andExpect(jsonPath("$.items[0].script_path_candidate").value(
                "/home/ops/private-gap.sh"
            ))
            .andExpect(jsonPath("$.runtime_bindings.ok").value(false))
            .andExpect(jsonPath("$.runtime_bindings.uncovered_references")
                .doesNotExist());
        mockMvc.perform(get(
            "/api/v1/machines/host-col/inventory/secret-findings"
        ).header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.total").value(1))
            .andExpect(jsonPath("$.items[0].path").value(
                "/home/ops/secret-holder.sh"
            ))
            .andExpect(jsonPath("$.secret_scan.findings_count").value(1))
            .andExpect(jsonPath("$.secret_scan.unreadable_count").value(0))
            .andExpect(jsonPath("$.secret_scan.findings").doesNotExist());
        mockMvc.perform(get(
            "/api/v1/machines/host-col/inventory/secret-unreadable"
        ).header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.total").value(0));
        mockMvc.perform(get(
            "/api/v1/machines/host-col/inventory/unreadable"
        ).header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.total").value(1))
            .andExpect(jsonPath("$.items[0].policy_category").value(
                "root_owned_dependency"
            ));
        mockMvc.perform(get(
            "/api/v1/machines/host-col/inventory/duplicate-groups"
        ).header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.total").value(1));

        mockMvc.perform(get("/api/v1/machines/host-col/scripts")
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.total").value(2))
            .andExpect(jsonPath("$.items.length()").value(2))
            .andExpect(jsonPath("$.manifest_scripts.length()").value(0))
            .andExpect(jsonPath("$.runtime_bindings.uncovered_references.length()")
                .value(1))
            .andExpect(jsonPath("$.secret_scan.findings.length()").value(1));
        mockMvc.perform(get("/api/v1/machines/host-col/scripts")
            .param("status", "managed")
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.total").value(1))
            .andExpect(jsonPath("$.items[0].path").value(
                "/usr/local/bin/managed.sh"
            ));
        mockMvc.perform(get("/api/v1/machines/host-col/scripts")
            .param("policy_category", "out_of_scope")
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.total").value(1));
        mockMvc.perform(get("/api/v1/machines/host-col/scripts")
            .param("q", "readonly")
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.total").value(1));
        var pagedScripts = read(mockMvc.perform(get(
            "/api/v1/machines/host-col/scripts"
        )
            .param("limit", "1")
            .param("offset", "1")
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andReturn());
        var scriptItems = (List<Map<String, Object>>) pagedScripts.get("items");
        assertThat(scriptItems).singleElement()
            .extracting(item -> item.get("path"))
            .isEqualTo("/home/ops/readonly.sh");
        mockMvc.perform(get("/api/v1/machines/host-col/scripts")
            .param("include_details", "false")
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.manifest_scripts.length()").value(0))
            .andExpect(jsonPath("$.runtime_bindings.uncovered_references.length()")
                .value(0))
            .andExpect(jsonPath("$.secret_scan.findings.length()").value(0));
        mockMvc.perform(get("/api/v1/machines/host-col/scripts")
            .param("limit", "501")
            .header("Authorization", AUTH))
            .andExpect(status().isUnprocessableContent());

        mockMvc.perform(get("/api/v1/machines/host-col/actions")
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.total").value(1))
            .andExpect(jsonPath("$.items[0].name").value("test.echo"))
            .andExpect(jsonPath("$.items[0].machine_id").value("host-col"))
            .andExpect(jsonPath("$.catalog_source").value("inventory_report"));
        registerMachine("host-empty");
        mockMvc.perform(get("/api/v1/machines/host-empty/scripts")
            .header("Authorization", AUTH))
            .andExpect(status().isNotFound());
        mockMvc.perform(get("/api/v1/machines/host-empty/actions")
            .header("Authorization", AUTH))
            .andExpect(status().isServiceUnavailable())
            .andExpect(jsonPath("$.code").value(
                "MACHINE_MANIFEST_UNAVAILABLE"
            ));
    }

    @Test
    void localManifestActionsAreListedWithoutLeakingScriptPaths()
        throws Exception {
        var manifest = tempDir.resolve("local-manifest.yaml");
        Files.writeString(
            manifest,
            """
            schema_version: 1
            scripts:
              - action: test.echo
                script: %s
                sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
                reference: scripts/echo.sh
                source: local-test
                category: test
                description: local catalog action
                timeout_seconds: 7
                risk_level: low
                requires_human: false
                auto_execute: true
                read_only: true
                deduplicate: false
                free_text_fields: [message]
                schema:
                  type: object
                  properties:
                    message:
                      type: string
                      minLength: 1
                  required: [message]
                  additionalProperties: false
                argv:
                  - param: message
            """.formatted(
                tempDir.resolve("scripts/echo.sh")
                    .toAbsolutePath()
                    .normalize()
            )
        );
        mockMvc.perform(post("/api/v1/machines")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"machine_id":"host-local","address":"host-local.example.invalid","transport":"ssh","manifest_path":"%s"}
                """.formatted(manifest)))
            .andExpect(status().isOk());

        var result = mockMvc.perform(get("/api/v1/machines/host-local/actions")
            .header("Authorization", AUTH))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.catalog_source").value("local_manifest"))
            .andExpect(jsonPath("$.total").value(1))
            .andExpect(jsonPath("$.items[0].name").value("test.echo"))
            .andExpect(jsonPath("$.items[0].machine_id").value("host-local"))
            .andExpect(jsonPath("$.items[0].risk_level").value("low"))
            .andExpect(jsonPath("$.items[0].requires_human").value(false))
            .andExpect(jsonPath("$.items[0].auto_execute").value(true))
            .andExpect(jsonPath("$.items[0].read_only").value(true))
            .andExpect(jsonPath("$.items[0].deduplicate").value(false))
            .andExpect(jsonPath("$.items[0].timeout_seconds").value(7.0))
            .andExpect(jsonPath("$.items[0].category").value("test"))
            .andExpect(jsonPath("$.items[0].source_script").value(
                "scripts/echo.sh"
            ))
            .andExpect(jsonPath("$.items[0].manifest_reference").value(
                "scripts/echo.sh"
            ))
            .andExpect(jsonPath("$.items[0].schema.properties.message.type")
                .value("string"))
            .andExpect(jsonPath("$.manifest").value(
                manifest.toAbsolutePath().normalize().toString()
            ))
            .andReturn();
        var body = codec.write(read(result));
        assertThat(body)
            .doesNotContain(
                tempDir.resolve("scripts/echo.sh")
                    .toAbsolutePath()
                    .normalize()
                    .toString()
            )
            .doesNotContain("script_path")
            .doesNotContain("argv");

        registerMachine("host-no-local-manifest");
        mockMvc.perform(get("/api/v1/machines/host-no-local-manifest/actions")
            .header("Authorization", AUTH))
            .andExpect(status().isServiceUnavailable())
            .andExpect(jsonPath("$.code").value(
                "MACHINE_MANIFEST_UNAVAILABLE"
            ));

        mockMvc.perform(post("/api/v1/machines")
            .header("Authorization", AUTH)
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"machine_id":"host-bad-local","address":"bad.example.invalid","transport":"ssh","manifest_path":"%s"}
                """.formatted(tempDir.resolve("missing-manifest.yaml"))))
            .andExpect(status().isOk());
        mockMvc.perform(get("/api/v1/machines/host-bad-local/actions")
            .header("Authorization", AUTH))
            .andExpect(status().isServiceUnavailable())
            .andExpect(jsonPath("$.code").value(
                "MACHINE_MANIFEST_UNAVAILABLE"
            ));
    }

    @Test
    void machineRegistryProvidesManifestFallbackForActionCatalog()
        throws Exception {
        var manifest = tempDir.resolve("registry-manifest.yaml");
        Files.writeString(
            manifest,
            """
            schema_version: 1
            scripts:
              - action: registry.echo
                script: scripts/registry-echo.sh
                reference: scripts/registry-echo.sh
                schema:
                  type: object
                  properties: {}
                argv: []
            """
        );
        var registryPath = tempDir.resolve("machines.yaml");
        Files.writeString(
            registryPath,
            """
            schema_version: 1
            machines:
              - machine_id: host-registry
                name: Host Registry
                address: host-registry.example.invalid
                transport: ssh
                manifest: %s
            """.formatted(manifest.getFileName())
        );
        var registrySettings = Settings.fromEnv(Map.of(
            "AIOPS_DATABASE_URL",
            "sqlite:///" + tempDir.resolve("registry.db"),
            "AIOPS_API_TOKEN",
            TOKEN,
            "AIOPS_MACHINE_REGISTRY",
            registryPath.toString()
        ));
        var registryMapper = newMapper();
        var registryCodec = new JsonCodec(registryMapper);
        try (var registryDatabase = Database.open(registrySettings)) {
            registryDatabase.initializeSchema(registrySettings);
            var registryMvc = buildMockMvc(
                registrySettings,
                registryDatabase,
                registryCodec,
                registryMapper
            );
            registryMvc.perform(post("/api/v1/machines")
                .header("Authorization", AUTH)
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                    {"machine_id":"host-registry","address":"host-registry.example.invalid","transport":"ssh"}
                    """))
                .andExpect(status().isOk());
            registryMvc.perform(get("/api/v1/machines/host-registry/actions")
                .header("Authorization", AUTH))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.catalog_source").value("local_manifest"))
                .andExpect(jsonPath("$.total").value(1))
                .andExpect(jsonPath("$.items[0].name").value("registry.echo"))
                .andExpect(jsonPath("$.manifest").value(
                    manifest.toAbsolutePath().normalize().toString()
                ));
        }
    }
}
