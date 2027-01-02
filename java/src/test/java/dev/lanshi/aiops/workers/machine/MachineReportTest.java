package dev.lanshi.aiops.workers.machine;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.lanshi.aiops.infrastructure.integrations.approvals.ApprovalHttpTransport;
import dev.lanshi.aiops.infrastructure.integrations.approvals.ApprovalHttpTransportException;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.json.JsonMapper;

class MachineReportTest {

    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );

    @TempDir
    Path tempDir;

    private record Workspace(
        Path scripts,
        Path manifest,
        Path unitDir,
        Path cronDir
    ) {}

    private static String sha256(Path path) throws Exception {
        return HexFormat.of().formatHex(
            MessageDigest.getInstance("SHA-256")
                .digest(Files.readAllBytes(path))
        );
    }

    private Workspace workspace(String name, String digest)
        throws Exception {
        var root = tempDir.resolve(name);
        var scripts = root.resolve("scripts");
        Files.createDirectories(scripts);
        var managed = scripts.resolve("managed.sh");
        Files.writeString(
            managed,
            "#!/usr/bin/env bash\nprintf 'managed\\n'\n"
        );
        var actualDigest = digest == null ? sha256(managed) : digest;
        var manifest = root.resolve("manifest.yaml");
        Files.writeString(
            manifest,
            """
            schema_version: 1
            scripts:
              - action: test.read
                script: "%s"
                sha256: "%s"
                reference: scripts/managed.sh
                source: test
                category: test
                risk_level: low
                requires_human: false
                auto_execute: false
                read_only: true
                deduplicate: false
                schema:
                  type: object
                  properties: {}
                  required: []
                  additionalProperties: false
                argv: []
            """.formatted(managed, actualDigest)
        );
        var unitDir = root.resolve("systemd");
        Files.createDirectories(unitDir);
        Files.writeString(
            unitDir.resolve("managed.service"),
            "[Service]\nExecStart=/bin/bash " + managed + "\n"
        );
        var cronDir = root.resolve("cron.d");
        Files.createDirectories(cronDir);
        return new Workspace(scripts, manifest, unitDir, cronDir);
    }

    private static MachineReportRequest request(
        Workspace workspace,
        String machineId,
        Path manifest,
        boolean runtimeAudit,
        boolean secretScan
    ) {
        return new MachineReportRequest(
            machineId,
            List.of(workspace.scripts()),
            manifest,
            null,
            null,
            null,
            3,
            runtimeAudit,
            List.of(workspace.unitDir()),
            List.of(workspace.cronDir()),
            secretScan
        );
    }

    private static final class FakeTransport
        implements ApprovalHttpTransport {

        final List<Request> requests = new ArrayList<>();
        final List<Response> responses = new ArrayList<>();
        RuntimeException error;

        @Override
        public Response send(Request request) {
            requests.add(request);
            if (error != null) {
                throw error;
            }
            return responses.removeFirst();
        }
    }

    private static ApprovalHttpTransport.Response json(
        int status,
        Object value
    ) {
        return new ApprovalHttpTransport.Response(
            status,
            CODEC.write(value).getBytes(StandardCharsets.UTF_8)
        );
    }

    @Test
    @SuppressWarnings("unchecked")
    void buildsCombinedReportWithInventoryRuntimeAndCatalog()
        throws Exception {
        var workspace = workspace("ok", null);
        var report = new MachineReportBuilder().build(
            request(workspace, "test-host", workspace.manifest(), true, false)
        );
        assertThat(report)
            .containsEntry("ok", true)
            .containsEntry("machine_id", "test-host")
            .containsEntry("inventory_ok", true)
            .containsEntry("runtime_ok", true)
            .containsEntry("runtime_ok", true);
        var counts = (Map<String, Object>) report.get("counts");
        assertThat(counts).containsEntry("managed", 1);
        var runtime = (Map<String, Object>) report.get(
            "runtime_bindings"
        );
        assertThat(runtime)
            .containsEntry("references_count", 1)
            .containsEntry("inventory", "machine:test-host");
        assertThat((List<?>) runtime.get("uncovered_references"))
            .isEmpty();
        var catalog = (List<Map<String, Object>>) report.get(
            "action_catalog"
        );
        assertThat(catalog).hasSize(1);
        assertThat(catalog.getFirst())
            .containsEntry("name", "test.read")
            .containsEntry("machine_id", "test-host")
            .containsEntry("manifest_reference", "scripts/managed.sh");
        assertThat(Path.of(String.valueOf(report.get("manifest"))))
            .isEqualTo(
                workspace.manifest().toAbsolutePath().normalize()
            );
    }

    @Test
    @SuppressWarnings("unchecked")
    void detectsUnmanagedReferenceManifestDriftAndValidationErrors()
        throws Exception {
        var workspace = workspace("drift", "0".repeat(64));
        Files.writeString(
            workspace.scripts().resolve("unmanaged.sh"),
            "#!/usr/bin/env bash\nexit 0\n"
        );
        Files.writeString(
            workspace.unitDir().resolve("hidden.service"),
            "[Service]\nExecStart=/bin/bash "
                + workspace.scripts().resolve("unmanaged.sh") + "\n"
        );
        var report = new MachineReportBuilder().build(
            request(workspace, "drift-host", workspace.manifest(), true, false)
        );
        assertThat(report)
            .containsEntry("inventory_ok", false)
            .containsEntry("runtime_ok", false)
            .containsEntry("ok", false);
        var runtime = (Map<String, Object>) report.get(
            "runtime_bindings"
        );
        var classification =
            (Map<String, Object>) runtime.get("classification_counts");
        assertThat(classification).containsEntry("managed_drift", 1);
        var uncovered = (List<Map<String, Object>>) runtime.get(
            "uncovered_references"
        );
        assertThat(uncovered).hasSize(2);
        assertThat(
            uncovered.stream()
                .map(item -> item.get("inventory_classification"))
                .toList()
        ).containsExactlyInAnyOrder("managed_drift", "unmanaged");
        var missing = new MachineReportBuilder().build(
            request(workspace, "drift-host", workspace.manifest(), false, false)
        );
        assertThat(missing)
            .containsEntry("runtime_bindings", null)
            .containsEntry("runtime_ok", null)
            .containsEntry("ok", false);

        assertThatThrownBy(() ->
            new MachineReportBuilder().build(
                MachineReportRequest.of("Bad ID", List.of(workspace.scripts()))
            )
        ).isInstanceOf(MachineReportException.class);
        assertThatThrownBy(() ->
            new MachineReportBuilder().build(
                MachineReportRequest.of("test-host", List.of())
            )
        )
            .isInstanceOf(MachineReportException.class)
            .hasMessageContaining("at least one root");
        var registry = tempDir.resolve("machines.yaml");
        Files.writeString(
            registry,
            """
            schema_version: 1
            machines:
              - machine_id: other-host
                transport: local
            """
        );
        assertThatThrownBy(() ->
            new MachineReportBuilder().build(
                new MachineReportRequest(
                    "test-host",
                    List.of(workspace.scripts()),
                    null,
                    null,
                    null,
                    registry,
                    3,
                    true,
                    null,
                    null,
                    false
                )
            )
        )
            .isInstanceOf(MachineReportException.class)
            .hasMessageContaining("machine not found");
    }

    @Test
    @SuppressWarnings("unchecked")
    void resolvesManifestAndRootsFromMachineRegistryAndScansSecrets()
        throws Exception {
        var workspace = workspace("registry", null);
        var registry = tempDir.resolve("registry.yaml");
        Files.writeString(
            registry,
            """
            schema_version: 1
            machines:
              - machine_id: test-host
                name: test-host
                address: localhost
                transport: local
                manifest: %s
            """.formatted(workspace.manifest())
        );
        var resolved = new MachineReportBuilder().build(
            new MachineReportRequest(
                "test-host",
                List.of(workspace.scripts()),
                null,
                null,
                null,
                registry,
                3,
                true,
                List.of(workspace.unitDir()),
                List.of(workspace.cronDir()),
                false
            )
        );
        assertThat(resolved).containsEntry("ok", true);
        assertThat(Path.of(String.valueOf(resolved.get("manifest"))))
            .isEqualTo(
                workspace.manifest().toAbsolutePath().normalize()
            );

        var leaky = workspace.scripts().resolve("leaky.py");
        var synthetic = "synthetic-inline-credential-123456";
        Files.writeString(
            leaky,
            "password = \"" + synthetic + "\"\n"
        );
        var report = new MachineReportBuilder().build(
            request(workspace, "secret-host", workspace.manifest(), true, true)
        );
        assertThat(report).containsEntry("secret_ok", false);
        assertThat(report).containsEntry("ok", false);
        var scan = (Map<String, Object>) report.get("secret_scan");
        assertThat(scan).containsEntry("findings_count", 1);
        var findings = (List<Map<String, Object>>) scan.get("findings");
        assertThat(findings.getFirst())
            .containsEntry("path", leaky.toRealPath().toString())
            .containsEntry("key", "password");
        assertThat(CODEC.write(report)).doesNotContain(synthetic);
    }

    @Test
    @SuppressWarnings("unchecked")
    void groupsAuditIncidentsStablyAndExcludesBlockedSecretCopies() {
        var report = new LinkedHashMap<String, Object>();
        report.put("machine_id", "test-host");
        report.put("generated_at", "2026-12-22T11:50:00Z");
        var runtime = new LinkedHashMap<String, Object>();
        runtime.put(
            "uncovered_references",
            List.of(
                Map.of(
                    "source_type",
                    "systemd",
                    "unit",
                    "/etc/systemd/system/gap.service",
                    "directive",
                    "ExecStart",
                    "script_path_candidate",
                    "/home/ops/missing.sh",
                    "inventory_classification",
                    "missing_path"
                ),
                Map.of(
                    "source_type",
                    "cron",
                    "file",
                    "/etc/cron.d/jobs",
                    "script_path_candidate",
                    "/home/ops/drift.sh",
                    "inventory_classification",
                    "managed_drift"
                )
            )
        );
        report.put("runtime_bindings", runtime);
        var driftManifest = new LinkedHashMap<String, Object>();
        driftManifest.put("action", "test.read");
        driftManifest.put("path", "/home/ops/managed.sh");
        driftManifest.put("reference", "scripts/managed.sh");
        driftManifest.put("status", "drift");
        driftManifest.put("expected_sha256", "0".repeat(64));
        driftManifest.put("actual_sha256", "1".repeat(64));
        report.put(
            "manifest_scripts",
            List.of(
                driftManifest,
                Map.of(
                    "action",
                    "test.ok",
                    "path",
                    "/home/ops/ok.sh",
                    "status",
                    "ok"
                )
            )
        );
        var blockedGroup = new LinkedHashMap<String, Object>();
        blockedGroup.put("path", "/home/ops/secret-a.py");
        blockedGroup.put("status", "ignored");
        blockedGroup.put("policy_category", "security_blocked");
        blockedGroup.put(
            "policy_reason",
            "hardcoded credential; do not onboard"
        );
        blockedGroup.put("sha256", "a".repeat(64));
        var blockedOther = new LinkedHashMap<>(blockedGroup);
        blockedOther.put("path", "/home/ops/secret-b.py");
        var blockedSecond = new LinkedHashMap<>(blockedGroup);
        blockedSecond.put("path", "/home/ops/ddns.sh");
        blockedSecond.put("sha256", "b".repeat(64));
        var runtimeDrift = new LinkedHashMap<String, Object>();
        runtimeDrift.put("path", "/home/ops/route.sh");
        runtimeDrift.put("status", "ignored");
        runtimeDrift.put("policy_category", "runtime_drift");
        runtimeDrift.put("policy_reason", "installed copy differs");
        runtimeDrift.put("sha256", "c".repeat(64));
        var vendor = new LinkedHashMap<String, Object>();
        vendor.put("path", "/home/ops/vendor.sh");
        vendor.put("status", "ignored");
        vendor.put("policy_category", "third_party_tools");
        vendor.put("sha256", "d".repeat(64));
        report.put(
            "scripts",
            List.of(
                blockedGroup,
                blockedOther,
                blockedSecond,
                runtimeDrift,
                vendor
            )
        );
        var secretScan = new LinkedHashMap<String, Object>();
        secretScan.put(
            "findings",
            List.of(
                Map.of(
                    "path",
                    "/home/ops/secret-a.py",
                    "line",
                    10,
                    "kind",
                    "sensitive_assignment",
                    "key",
                    "secret",
                    "severity",
                    "high",
                    "fingerprint",
                    "secret-scan-" + "1".repeat(24)
                ),
                Map.of(
                    "path",
                    "/home/ops/other.sh",
                    "line",
                    4,
                    "kind",
                    "sensitive_assignment",
                    "key",
                    "password",
                    "severity",
                    "high",
                    "fingerprint",
                    "secret-scan-" + "2".repeat(24)
                ),
                Map.of(
                    "path",
                    "/home/ops/other.sh",
                    "line",
                    8,
                    "kind",
                    "known_token_prefix",
                    "key",
                    "token_prefix",
                    "severity",
                    "high",
                    "fingerprint",
                    "secret-scan-" + "3".repeat(24)
                )
            )
        );
        report.put("secret_scan", secretScan);
        var incidents = MachineReportAuditIncidents.build(report);
        assertThat(incidents).hasSize(7);
        var byName = new LinkedHashMap<String, List<Map<String, Object>>>();
        for (var incident : incidents) {
            assertThat(incident)
                .containsEntry("source", "script-audit")
                .containsEntry("service", "script-management")
                .containsEntry("target", "test-host");
            assertThat(String.valueOf(incident.get("fingerprint")))
                .startsWith("script-audit-");
            var alert = (Map<String, Object>) incident.get("alert");
            byName.computeIfAbsent(
                String.valueOf(alert.get("alert_name")),
                key -> new ArrayList<>()
            ).add(incident);
        }
        assertThat(byName.get("ScriptRuntimeReferenceUncovered"))
            .hasSize(2);
        assertThat(byName.get("ScriptManifestIntegrityFailure"))
            .hasSize(1);
        assertThat(byName.get("ScriptSecurityBlocked")).hasSize(2);
        var grouped = byName.get("ScriptSecurityBlocked").stream()
            .filter(item ->
                "a".repeat(64).equals(
                    ((Map<String, Object>) item.get("alert")).get(
                        "sha256"
                    )
                )
            )
            .findFirst()
            .orElseThrow();
        @SuppressWarnings("unchecked")
        var groupedPaths = (List<Object>) (
            (Map<String, Object>) grouped.get("alert")
        ).get("paths");
        assertThat(groupedPaths).containsExactly(
            "/home/ops/secret-a.py",
            "/home/ops/secret-b.py"
        );
        var secret = byName.get("ScriptSecretFinding");
        assertThat(secret).hasSize(1);
        var secretAlert = (Map<String, Object>) secret.getFirst().get(
            "alert"
        );
        assertThat(secretAlert).containsEntry(
            "path",
            "/home/ops/other.sh"
        );
        assertThat((List<?>) secretAlert.get("findings")).hasSize(2);
        assertThat(byName.get("ScriptRuntimeDrift")).hasSize(1);
        assertThat(CODEC.write(incidents)).doesNotContain(
            "/home/ops/vendor.sh"
        );
        assertThat(
            incidents.stream()
                .map(item -> item.get("fingerprint"))
                .toList()
        ).isEqualTo(
            MachineReportAuditIncidents.build(report).stream()
                .map(item -> item.get("fingerprint"))
                .toList()
        );
    }

    @Test
    void uploadsReportsAndEmitsIncidentsWithErrorClassification()
        throws Exception {
        var workspace = workspace("upload", null);
        var report = new MachineReportBuilder().build(
            request(workspace, "test-host", workspace.manifest(), true, false)
        );
        var transport = new FakeTransport();
        transport.responses.add(
            json(
                200,
                Map.of(
                    "inventory_summary",
                    Map.of("ok", true),
                    "snapshot_id",
                    7
                )
            )
        );
        transport.responses.add(
            json(
                201,
                Map.of(
                    "incident_id",
                    "INC-2026-A",
                    "fingerprint",
                    "script-audit-a",
                    "status",
                    "RECEIVED",
                    "severity",
                    "medium"
                )
            )
        );
        transport.responses.add(
            json(
                200,
                Map.of(
                    "incident_id",
                    "INC-2026-B",
                    "fingerprint",
                    "script-audit-b",
                    "status",
                    "RECEIVED",
                    "severity",
                    "high"
                )
            )
        );
        var uploader = new MachineReportUploader(transport);
        var uploaded = uploader.uploadReport(
            report,
            "http://api.test/",
            "synthetic-token",
            15.0
        );
        assertThat(uploaded)
            .containsEntry("snapshot_id", 7);
        var uploadRequest = transport.requests.getFirst();
        assertThat(uploadRequest.uri().toString())
            .isEqualTo(
                "http://api.test/api/v1/machines/test-host/inventory"
            );
        assertThat(uploadRequest.headers()).containsEntry(
            "Authorization",
            "Bearer synthetic-token"
        );
        assertThat(uploadRequest.body())
            .isEqualTo(CODEC.write(report));

        var incidents = List.of(
            Map.<String, Object>of(
                "source",
                "script-audit",
                "target",
                "test-host",
                "severity",
                "medium",
                "fingerprint",
                "script-audit-a",
                "alert",
                Map.of("alert_name", "First")
            ),
            Map.<String, Object>of(
                "source",
                "script-audit",
                "target",
                "test-host",
                "severity",
                "high",
                "fingerprint",
                "script-audit-b",
                "alert",
                Map.of("alert_name", "Second")
            )
        );
        var emitted = uploader.emitIncidents(
            incidents,
            "http://api.test/",
            "synthetic-token",
            15.0
        );
        assertThat(emitted)
            .containsEntry("total", 2)
            .containsEntry("created", 1)
            .containsEntry("deduplicated", 1);
        @SuppressWarnings("unchecked")
        var items = (List<Map<String, Object>>) emitted.get("items");
        assertThat(items)
            .extracting(item -> item.get("incident_id"))
            .containsExactly("INC-2026-A", "INC-2026-B");
        assertThat(items.getFirst())
            .containsEntry("created", true)
            .containsEntry("deduplicated", false);
        var incidentRequest = transport.requests.get(1);
        assertThat(incidentRequest.uri().toString())
            .isEqualTo("http://api.test/api/v1/incidents");
        assertThat(incidentRequest.headers()).containsEntry(
            "Authorization",
            "Bearer synthetic-token"
        );
        assertThat(CODEC.readMap(incidentRequest.body()))
            .containsEntry("fingerprint", "script-audit-a");

        var empty = uploader.emitIncidents(
            List.of(),
            "http://api.test",
            "token",
            15.0
        );
        assertThat(empty)
            .containsEntry("total", 0)
            .containsEntry("created", 0)
            .containsEntry("deduplicated", 0);
        assertThat(transport.requests).hasSize(3);

        var rejecting = new FakeTransport();
        rejecting.responses.add(
            json(
                401,
                Map.of(
                    "code",
                    "UNAUTHENTICATED",
                    "message",
                    "Missing or invalid API token"
                )
            )
        );
        assertThatThrownBy(() ->
            new MachineReportUploader(rejecting).uploadReport(
                report,
                "http://api.test",
                "bad-token",
                15.0
            )
        ).isInstanceOfSatisfying(MachineUploadException.class, error -> {
            assertThat(error.code()).isEqualTo("UNAUTHENTICATED");
            assertThat(error.statusCode()).isEqualTo(401);
            assertThat(error.message()).doesNotContain("bad-token");
        });
        var broken = new FakeTransport();
        broken.error = new ApprovalHttpTransportException(
            false,
            "connect",
            new RuntimeException("connect")
        );
        assertThatThrownBy(() ->
            new MachineReportUploader(broken).uploadReport(
                report,
                "http://api.test",
                "token",
                15.0
            )
        )
            .isInstanceOf(MachineReportException.class)
            .hasMessageContaining("upload request failed");
        assertThatThrownBy(() ->
            uploader.uploadReport(
                report,
                "http://api.test",
                "",
                15.0
            )
        ).isInstanceOf(MachineReportException.class);
        assertThatThrownBy(() ->
            uploader.emitIncidents(
                incidents,
                "http://api.test",
                "token",
                15.0
            )
        ).isInstanceOf(MachineReportException.class);
    }
}
