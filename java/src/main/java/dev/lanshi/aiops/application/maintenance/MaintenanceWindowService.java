package dev.lanshi.aiops.application.maintenance;

import dev.lanshi.aiops.contracts.MaintenanceWindowCreate;
import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import dev.lanshi.aiops.domain.time.Timestamps;
import dev.lanshi.aiops.infrastructure.persistence.IncidentRepository;
import dev.lanshi.aiops.infrastructure.persistence.MaintenanceWindowRecord;
import java.security.SecureRandom;
import java.time.ZoneOffset;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.stereotype.Service;

/**
 * Maintenance/silence window management for alert suppression.
 */
@Service
public final class MaintenanceWindowService {

    private static final SecureRandom RANDOM = new SecureRandom();
    private final IncidentRepository repository;

    public MaintenanceWindowService(IncidentRepository repository) {
        this.repository = repository;
    }

    public static Map<String, Object> toMap(
        MaintenanceWindowRecord window
    ) {
        var map = new LinkedHashMap<String, Object>();
        map.put("window_id", window.windowId());
        map.put("name", window.name());
        map.put("machine_id", window.machineId());
        map.put("service", window.service());
        map.put("alert_name", window.alertName());
        map.put("starts_at", Timestamps.isoformatZ(window.startsAt()));
        map.put("ends_at", Timestamps.isoformatZ(window.endsAt()));
        map.put("reason", window.reason());
        map.put("created_by", window.createdBy());
        map.put("active", window.active());
        map.put("created_at", Timestamps.isoformatZ(window.createdAt()));
        return map;
    }

    public Map<String, Object> create(
        MaintenanceWindowCreate request,
        String actor
    ) {
        var now = Timestamps.utcNow();
        var random = new byte[5];
        RANDOM.nextBytes(random);
        var windowId = "MW-" + now.atZone(ZoneOffset.UTC).getYear()
            + "-" + HexFormat.of().formatHex(random).toUpperCase();
        var createdBy = actor == null ? "" : actor;
        if (createdBy.length() > 128) {
            createdBy = createdBy.substring(0, 128);
        }
        var record = new MaintenanceWindowRecord(
            0,
            windowId,
            request.name(),
            request.machineId(),
            request.service(),
            request.alertName(),
            request.startsAt(),
            request.endsAt(),
            request.reason(),
            Boolean.TRUE.equals(request.active()),
            createdBy,
            now
        );
        repository.insertMaintenanceWindow(record);
        return toMap(record);
    }

    public Map<String, Object> list(
        boolean activeOnly,
        int limit,
        int offset
    ) {
        List<MaintenanceWindowRecord> rows =
            repository.listMaintenanceWindows(
                activeOnly,
                limit,
                offset
            );
        var items = rows.stream()
            .map(MaintenanceWindowService::toMap)
            .toList();
        var result = new LinkedHashMap<String, Object>();
        result.put("items", items);
        result.put("limit", limit);
        result.put("offset", offset);
        return result;
    }

    public Map<String, Object> deactivate(String windowId) {
        var window = repository.findMaintenanceWindow(windowId)
            .orElseThrow(() -> new ApiError(
                ErrorCode.MAINTENANCE_WINDOW_NOT_FOUND,
                "Maintenance window not found: " + windowId
            ));
        repository.updateMaintenanceWindowActive(windowId, false);
        return toMap(window.withActive(false));
    }
}
