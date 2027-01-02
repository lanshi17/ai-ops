package dev.lanshi.aiops.workers.machine;

import java.nio.file.Path;
import java.util.List;

/**
 * Inputs for a read-only machine script management report.
 */
public record MachineReportRequest(
    String machineId,
    List<Path> roots,
    Path manifestPath,
    Path policyPath,
    Path hostCatalogPath,
    Path machineRegistryPath,
    int maxDepth,
    boolean runtimeAudit,
    List<Path> unitDirs,
    List<Path> cronDirs,
    boolean secretScan
) {

    public MachineReportRequest {
        roots = roots == null ? List.of() : List.copyOf(roots);
        unitDirs = unitDirs == null ? null : List.copyOf(unitDirs);
        cronDirs = cronDirs == null ? null : List.copyOf(cronDirs);
    }

    public static MachineReportRequest of(
        String machineId,
        List<Path> roots
    ) {
        return new MachineReportRequest(
            machineId,
            roots,
            null,
            null,
            null,
            null,
            3,
            true,
            null,
            null,
            false
        );
    }
}
