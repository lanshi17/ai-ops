package dev.lanshi.aiops.interfaces.http;

import dev.lanshi.aiops.application.identity.RolePolicy;
import dev.lanshi.aiops.application.maintenance.MaintenanceWindowService;
import dev.lanshi.aiops.contracts.MaintenanceWindowCreate;
import dev.lanshi.aiops.contracts.ValidationException;
import jakarta.servlet.http.HttpServletRequest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Maintenance/silence window HTTP endpoints.
 */
@RestController
public final class MaintenanceWindowsController {

    private final MaintenanceWindowService maintenanceWindowService;
    private final RequestAuthenticator authenticator;

    public MaintenanceWindowsController(
        MaintenanceWindowService maintenanceWindowService,
        RequestAuthenticator authenticator
    ) {
        this.maintenanceWindowService = maintenanceWindowService;
        this.authenticator = authenticator;
    }

    @PostMapping("/api/v1/maintenance-windows")
    public ResponseEntity<Map<String, Object>> create(
        @RequestBody MaintenanceWindowCreate payload,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        RolePolicy.requireRole(principal, "operator");
        if (
            payload.machineId() != null
                && !payload.machineId().isEmpty()
        ) {
            RolePolicy.requireMachineAccess(
                principal,
                payload.machineId()
            );
        }
        return ResponseEntity.status(201).body(
            maintenanceWindowService.create(
                payload,
                principal.username()
            )
        );
    }

    @GetMapping("/api/v1/maintenance-windows")
    @SuppressWarnings("unchecked")
    public Map<String, Object> list(
        @RequestParam(defaultValue = "false") boolean active,
        @RequestParam(defaultValue = "100") int limit,
        @RequestParam(defaultValue = "0") int offset,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        if (limit < 1 || limit > 500) {
            throw new ValidationException(
                "limit",
                "Input should be between 1 and 500",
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
        var result = maintenanceWindowService.list(
            active,
            limit,
            offset
        );
        var scope = RolePolicy.machineScope(principal);
        if (scope != null) {
            var filtered = new ArrayList<Map<String, Object>>();
            for (var item : (List<Map<String, Object>>) result.get(
                "items"
            )) {
                var machineId = item.get("machine_id");
                if (
                    machineId == null
                        || scope.contains(String.valueOf(machineId))
                ) {
                    filtered.add(item);
                }
            }
            var scoped = new LinkedHashMap<>(result);
            scoped.put("items", filtered);
            return scoped;
        }
        return result;
    }

    @DeleteMapping("/api/v1/maintenance-windows/{windowId}")
    public Map<String, Object> deactivate(
        @PathVariable String windowId,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        RolePolicy.requireRole(principal, "operator");
        return maintenanceWindowService.deactivate(windowId);
    }
}
