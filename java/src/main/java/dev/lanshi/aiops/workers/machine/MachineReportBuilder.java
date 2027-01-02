package dev.lanshi.aiops.workers.machine;

import dev.lanshi.aiops.infrastructure.config.MachineRegistryLoader;
import dev.lanshi.aiops.infrastructure.execution.manifest.HostCatalog;
import dev.lanshi.aiops.infrastructure.execution.manifest.HostCatalogLoader;
import dev.lanshi.aiops.infrastructure.execution.manifest.ManifestScript;
import dev.lanshi.aiops.infrastructure.execution.manifest.ScriptManifestLoader;
import dev.lanshi.aiops.infrastructure.execution.manifest.ScriptPathExpander;
import dev.lanshi.aiops.infrastructure.execution.registry.ManifestActionCatalog;
import dev.lanshi.aiops.infrastructure.script.RuntimeBindingAuditor;
import dev.lanshi.aiops.infrastructure.script.ScriptInventoryOptions;
import dev.lanshi.aiops.infrastructure.script.ScriptInventoryScanner;
import dev.lanshi.aiops.infrastructure.script.SecretScanner;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Builds the combined machine script management report from inventory,
 * runtime binding audit, secret scan and manifest action catalog.
 */
public final class MachineReportBuilder {

    private final ScriptInventoryScanner inventoryScanner;
    private final RuntimeBindingAuditor runtimeAuditor;
    private final SecretScanner secretScanner;

    public MachineReportBuilder() {
        this(
            new ScriptInventoryScanner(),
            new RuntimeBindingAuditor(),
            new SecretScanner()
        );
    }

    public MachineReportBuilder(
        ScriptInventoryScanner inventoryScanner,
        RuntimeBindingAuditor runtimeAuditor,
        SecretScanner secretScanner
    ) {
        this.inventoryScanner = inventoryScanner;
        this.runtimeAuditor = runtimeAuditor;
        this.secretScanner = secretScanner;
    }

    public Map<String, Object> build(MachineReportRequest request) {
        if (
            request == null
                || request.machineId() == null
                || !MachineHeartbeatClient.MACHINE_ID_PATTERN
                    .matcher(request.machineId())
                    .matches()
        ) {
            throw new MachineReportException(
                "machine_id must match ^[a-z0-9][a-z0-9_.-]{0,63}$"
            );
        }
        var machineId = request.machineId();
        var roots = new ArrayList<Path>(request.roots());
        HostCatalog catalog = null;
        Map<String, ManifestScript> catalogEntries = Map.of();
        String resolvedCatalog = null;
        if (request.hostCatalogPath() != null) {
            catalog = HostCatalogLoader.load(request.hostCatalogPath());
            if (roots.isEmpty()) {
                roots.addAll(catalog.roots());
            }
            resolvedCatalog = catalog.sourcePath().toString();
            catalogEntries = catalog.actions();
        }
        var resolvedManifest = resolvedCatalog != null
            ? resolvedCatalog
            : resolveManifest(
                machineId,
                request.manifestPath(),
                request.machineRegistryPath()
            );
        if (
            roots.isEmpty()
                && resolvedManifest != null
                && !resolvedManifest.isEmpty()
        ) {
            roots.addAll(
                ScriptManifestLoader.loadRoots(
                    Path.of(resolvedManifest)
                )
            );
        }
        if (roots.isEmpty()) {
            throw new MachineReportException(
                "at least one root is required (--root, AIOPS_SCRIPT_ROOTS or manifest roots)"
            );
        }
        var inventory = inventoryScanner.build(
            new ScriptInventoryOptions(
                roots,
                resolvedCatalog == null
                        && resolvedManifest != null
                    ? Path.of(resolvedManifest)
                    : null,
                resolvedCatalog == null ? request.policyPath() : null,
                resolvedCatalog == null
                    ? null
                    : Path.of(resolvedCatalog),
                machineId,
                request.maxDepth()
            )
        );
        var report = new LinkedHashMap<>(inventory);
        report.put("inventory_ok", inventory.get("ok"));
        Object runtimeOk = null;
        if (request.runtimeAudit()) {
            var statusMap = runtimeAuditor.inventoryMapFromDocument(
                report
            );
            var runtime = runtimeAuditor.auditFromMap(
                statusMap,
                request.unitDirs(),
                request.cronDirs(),
                "machine:" + machineId
            );
            report.put("runtime_bindings", runtime);
            runtimeOk = runtime.get("ok");
            report.put("runtime_ok", runtimeOk);
        } else {
            report.put("runtime_bindings", null);
            report.put("runtime_ok", null);
        }
        Object secretOk = null;
        if (request.secretScan()) {
            var scan = secretScanner.scanReportScripts(report);
            report.put("secret_scan", scan);
            secretOk = scan.get("ok");
            report.put("secret_ok", secretOk);
        } else {
            report.put("secret_scan", null);
            report.put("secret_ok", null);
        }
        var actionCatalog = new ArrayList<Map<String, Object>>();
        String actionCatalogError = null;
        if (resolvedManifest != null) {
            try {
                Map<String, ManifestScript> entries;
                Map<
                    String,
                    dev.lanshi.aiops.infrastructure.execution.registry.ActionDefinition
                > definitions;
                if (catalog != null) {
                    entries = catalogEntries;
                    definitions = ManifestActionCatalog.build(
                        new ScriptManifestLoader.LoadedManifest(
                            catalog.sourcePath(),
                            catalog.actions()
                        )
                    );
                } else {
                    var loaded = ScriptManifestLoader.load(
                        Path.of(resolvedManifest)
                    );
                    entries = loaded.scripts();
                    definitions = ManifestActionCatalog.build(loaded);
                }
                for (var actionName : entries.keySet().stream().sorted().toList()) {
                    var definition = definitions.get(actionName);
                    if (definition == null) {
                        continue;
                    }
                    var metadata = new LinkedHashMap<>(
                        definition.metadata()
                    );
                    metadata.put("machine_id", machineId);
                    metadata.put(
                        "manifest_reference",
                        entries.get(actionName).reference()
                    );
                    actionCatalog.add(metadata);
                }
            } catch (RuntimeException exception) {
                actionCatalog = new ArrayList<>();
                actionCatalogError = exception.getClass().getSimpleName();
            }
        }
        report.put("action_catalog", actionCatalog);
        report.put("action_catalog_error", actionCatalogError);
        boolean ok =
            Boolean.TRUE.equals(report.get("inventory_ok"))
                && !Boolean.FALSE.equals(runtimeOk)
                && !Boolean.FALSE.equals(secretOk);
        report.put("ok", ok);
        return report;
    }

    private static String resolveManifest(
        String machineId,
        Path manifestPath,
        Path machineRegistryPath
    ) {
        if (manifestPath != null) {
            return ScriptPathExpander
                .expandUserPath(manifestPath)
                .toString();
        }
        if (machineRegistryPath != null) {
            var registry = MachineRegistryLoader.load(
                machineRegistryPath
            );
            var machine = registry.findByMachineId(machineId);
            if (machine == null) {
                throw new MachineReportException(
                    "machine not found in registry: " + machineId
                );
            }
            if (machine.manifestPath() == null) {
                throw new MachineReportException(
                    "machine " + machineId
                        + " has no manifest in the machine registry"
                );
            }
            return machine.manifestPath().toString();
        }
        return null;
    }
}
