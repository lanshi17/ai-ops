package dev.lanshi.aiops.interfaces.http;

import dev.lanshi.aiops.application.identity.RolePolicy;
import dev.lanshi.aiops.application.machines.MachineService;
import dev.lanshi.aiops.contracts.MachineCreate;
import dev.lanshi.aiops.contracts.MachineUpdate;
import dev.lanshi.aiops.contracts.ResourceSnapshotCreate;
import dev.lanshi.aiops.contracts.ValidationException;
import dev.lanshi.aiops.infrastructure.config.Settings;
import jakarta.servlet.http.HttpServletRequest;
import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Machine registry, detail, update and heartbeat endpoints.
 */
@RestController
public final class MachinesController {

    private final RequestAuthenticator authenticator;
    private final MachineService machineService;
    private final Settings settings;

    public MachinesController(
        RequestAuthenticator authenticator,
        MachineService machineService,
        Settings settings
    ) {
        this.authenticator = authenticator;
        this.machineService = machineService;
        this.settings = settings;
    }

    @GetMapping("/api/v1/machines")
    public Map<String, Object> listMachines(
        @RequestParam(required = false) Boolean enabled,
        @RequestParam(required = false) String transport,
        @RequestParam(required = false) String environment,
        @RequestParam(required = false) String tag,
        @RequestParam(required = false) String q,
        @RequestParam(required = false) String status,
        @RequestParam(defaultValue = "50") int limit,
        @RequestParam(defaultValue = "0") int offset,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        if (limit < 1 || limit > 200) {
            throw new ValidationException(
                "limit",
                "Input should be between 1 and 200",
                "greater_than_equal"
            );
        }
        if (offset < 0) {
            throw new ValidationException(
                "offset",
                "Input should be greater than or equal to 0",
                "greater_than_equal"
            );
        }
        return machineService.listMachines(
            enabled,
            blankToNull(transport),
            blankToNull(environment),
            blankToNull(tag),
            q,
            blankToNull(status),
            RolePolicy.machineScope(principal),
            limit,
            offset
        );
    }

    @GetMapping("/api/v1/machines/{machineId}")
    public Map<String, Object> getMachine(
        @PathVariable String machineId,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        RolePolicy.requireMachineAccess(principal, machineId);
        return machineService.getMachine(machineId);
    }

    @PostMapping("/api/v1/machines")
    public Map<String, Object> createMachine(
        @RequestBody MachineCreate payload,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        RolePolicy.requireRole(principal, "admin");
        return machineService.createMachine(
            payload,
            principal.username(),
            principal.role(),
            RequestIdResolver.fromRequest(request)
        );
    }

    @PatchMapping("/api/v1/machines/{machineId}")
    public Map<String, Object> updateMachine(
        @PathVariable String machineId,
        @RequestBody MachineUpdate payload,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        RolePolicy.requireRole(principal, "admin");
        return machineService.updateMachine(
            machineId,
            payload,
            principal.username(),
            principal.role(),
            RequestIdResolver.fromRequest(request)
        );
    }

    @PostMapping("/api/v1/machines/{machineId}/heartbeat")
    public Map<String, Object> heartbeat(
        @PathVariable String machineId,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        RolePolicy.requireRole(principal, "operator");
        RolePolicy.requireMachineAccess(principal, machineId);
        return machineService.heartbeat(machineId);
    }

    @PostMapping("/api/v1/machines/{machineId}/resources")
    public ResponseEntity<Map<String, Object>> reportResources(
        @PathVariable String machineId,
        @RequestBody ResourceSnapshotCreate payload,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        RolePolicy.requireRole(principal, "operator");
        RolePolicy.requireMachineAccess(principal, machineId);
        var result = machineService.recordResources(
            machineId,
            payload,
            principal.username(),
            principal.role(),
            RequestIdResolver.fromRequest(request)
        );
        return ResponseEntity.status(
            Boolean.TRUE.equals(result.get("idempotent")) ? 200 : 201
        ).body(result);
    }

    @GetMapping("/api/v1/machines/{machineId}/resources")
    public Map<String, Object> getResources(
        @PathVariable String machineId,
        @RequestParam(defaultValue = "50") int limit,
        @RequestParam(defaultValue = "0") int offset,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        RolePolicy.requireMachineAccess(principal, machineId);
        if (limit < 1 || limit > 200) {
            throw new ValidationException(
                "limit",
                "Input should be between 1 and 200",
                "greater_than_equal"
            );
        }
        if (offset < 0) {
            throw new ValidationException(
                "offset",
                "Input should be greater than or equal to 0",
                "greater_than_equal"
            );
        }
        return machineService.getResources(machineId, limit, offset);
    }

    @PostMapping("/api/v1/machines/{machineId}/inventory")
    public Map<String, Object> reportInventory(
        @PathVariable String machineId,
        @RequestBody Object payload,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        RolePolicy.requireRole(principal, "operator");
        RolePolicy.requireMachineAccess(principal, machineId);
        return machineService.recordInventory(
            machineId,
            payload,
            principal.username(),
            principal.role(),
            RequestIdResolver.fromRequest(request),
            settings.maxRequestBytes()
        );
    }

    @GetMapping("/api/v1/machines/{machineId}/inventory")
    public Map<String, Object> getInventory(
        @PathVariable String machineId,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        RolePolicy.requireMachineAccess(principal, machineId);
        return machineService.getInventory(machineId);
    }

    @GetMapping("/api/v1/machines/{machineId}/inventory/history")
    public Map<String, Object> inventoryHistory(
        @PathVariable String machineId,
        @RequestParam(defaultValue = "50") int limit,
        @RequestParam(defaultValue = "0") int offset,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        RolePolicy.requireMachineAccess(principal, machineId);
        if (limit < 1 || limit > 100) {
            throw new ValidationException(
                "limit",
                "Input should be between 1 and 100",
                "greater_than_equal"
            );
        }
        if (offset < 0) {
            throw new ValidationException(
                "offset",
                "Input should be greater than or equal to 0",
                "greater_than_equal"
            );
        }
        return machineService.listInventoryHistory(machineId, limit, offset);
    }

    @GetMapping("/api/v1/machines/{machineId}/inventory/snapshots")
    public Map<String, Object> inventorySnapshots(
        @PathVariable String machineId,
        @RequestParam(defaultValue = "20") int limit,
        @RequestParam(defaultValue = "0") int offset,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        RolePolicy.requireMachineAccess(principal, machineId);
        if (limit < 1 || limit > 100) {
            throw new ValidationException(
                "limit",
                "Input should be between 1 and 100",
                "greater_than_equal"
            );
        }
        if (offset < 0) {
            throw new ValidationException(
                "offset",
                "Input should be greater than or equal to 0",
                "greater_than_equal"
            );
        }
        return machineService.listInventorySnapshots(machineId, limit, offset);
    }

    @GetMapping("/api/v1/machines/{machineId}/inventory/snapshots/{snapshotId}")
    public Map<String, Object> inventorySnapshotDetail(
        @PathVariable String machineId,
        @PathVariable long snapshotId,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        RolePolicy.requireMachineAccess(principal, machineId);
        return machineService.getInventorySnapshot(machineId, snapshotId);
    }

    @GetMapping("/api/v1/machines/{machineId}/inventory/diff")
    public Map<String, Object> inventoryDiff(
        @PathVariable String machineId,
        @RequestParam(name = "from_snapshot_id", required = false) Long fromSnapshotId,
        @RequestParam(name = "to_snapshot_id", required = false) Long toSnapshotId,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        RolePolicy.requireMachineAccess(principal, machineId);
        if (
            (fromSnapshotId != null && fromSnapshotId < 1)
                || (toSnapshotId != null && toSnapshotId < 1)
        ) {
            throw new ValidationException(
                "from_snapshot_id",
                "Input should be greater than or equal to 1",
                "greater_than_equal"
            );
        }
        return machineService.getInventoryDiff(
            machineId,
            fromSnapshotId,
            toSnapshotId
        );
    }

    @GetMapping("/api/v1/machines/{machineId}/scripts")
    public Map<String, Object> machineScripts(
        @PathVariable String machineId,
        @RequestParam(required = false) String status,
        @RequestParam(name = "policy_category", required = false) String policyCategory,
        @RequestParam(required = false) String q,
        @RequestParam(defaultValue = "200") int limit,
        @RequestParam(defaultValue = "0") int offset,
        @RequestParam(name = "include_details", defaultValue = "true") boolean includeDetails,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        RolePolicy.requireMachineAccess(principal, machineId);
        validatePaging(limit, 1, 500, offset);
        return machineService.listMachineScripts(
            machineId,
            blankToNull(status),
            blankToNull(policyCategory),
            blankToNull(q),
            limit,
            offset,
            includeDetails
        );
    }

    @GetMapping("/api/v1/machines/{machineId}/inventory/runtime-findings")
    public Map<String, Object> runtimeFindings(
        @PathVariable String machineId,
        @RequestParam(defaultValue = "50") int limit,
        @RequestParam(defaultValue = "0") int offset,
        HttpServletRequest request
    ) {
        return inventoryCollection(
            machineId,
            "runtime-findings",
            limit,
            offset,
            500,
            request
        );
    }

    @GetMapping("/api/v1/machines/{machineId}/inventory/secret-findings")
    public Map<String, Object> secretFindings(
        @PathVariable String machineId,
        @RequestParam(defaultValue = "50") int limit,
        @RequestParam(defaultValue = "0") int offset,
        HttpServletRequest request
    ) {
        return inventoryCollection(
            machineId,
            "secret-findings",
            limit,
            offset,
            500,
            request
        );
    }

    @GetMapping("/api/v1/machines/{machineId}/inventory/secret-unreadable")
    public Map<String, Object> secretUnreadable(
        @PathVariable String machineId,
        @RequestParam(defaultValue = "50") int limit,
        @RequestParam(defaultValue = "0") int offset,
        HttpServletRequest request
    ) {
        return inventoryCollection(
            machineId,
            "secret-unreadable",
            limit,
            offset,
            100,
            request
        );
    }

    @GetMapping("/api/v1/machines/{machineId}/inventory/unreadable")
    public Map<String, Object> unreadable(
        @PathVariable String machineId,
        @RequestParam(defaultValue = "50") int limit,
        @RequestParam(defaultValue = "0") int offset,
        HttpServletRequest request
    ) {
        return inventoryCollection(
            machineId,
            "unreadable",
            limit,
            offset,
            100,
            request
        );
    }

    @GetMapping("/api/v1/machines/{machineId}/inventory/duplicate-groups")
    public Map<String, Object> duplicateGroups(
        @PathVariable String machineId,
        @RequestParam(defaultValue = "50") int limit,
        @RequestParam(defaultValue = "0") int offset,
        HttpServletRequest request
    ) {
        return inventoryCollection(
            machineId,
            "duplicate-groups",
            limit,
            offset,
            100,
            request
        );
    }

    @GetMapping("/api/v1/machines/{machineId}/actions")
    public Map<String, Object> machineActions(
        @PathVariable String machineId,
        @RequestParam(defaultValue = "50") int limit,
        @RequestParam(defaultValue = "0") int offset,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        RolePolicy.requireMachineAccess(principal, machineId);
        validatePaging(limit, 1, 200, offset);
        return machineService.listMachineActions(machineId, limit, offset);
    }

    private Map<String, Object> inventoryCollection(
        String machineId,
        String kind,
        int limit,
        int offset,
        int maxLimit,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        RolePolicy.requireMachineAccess(principal, machineId);
        validatePaging(limit, 1, maxLimit, offset);
        return machineService.listInventoryCollection(
            machineId,
            kind,
            limit,
            offset
        );
    }

    private static void validatePaging(
        int limit,
        int min,
        int max,
        int offset
    ) {
        if (limit < min || limit > max) {
            throw new ValidationException(
                "limit",
                "Input should be between " + min + " and " + max,
                "greater_than_equal"
            );
        }
        if (offset < 0) {
            throw new ValidationException(
                "offset",
                "Input should be greater than or equal to 0",
                "greater_than_equal"
            );
        }
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value;
    }
}
