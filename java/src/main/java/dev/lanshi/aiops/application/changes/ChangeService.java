package dev.lanshi.aiops.application.changes;

import dev.lanshi.aiops.contracts.ChangeRecordCreate;
import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import dev.lanshi.aiops.domain.time.Timestamps;
import dev.lanshi.aiops.infrastructure.persistence.ChangeRecordRecord;
import dev.lanshi.aiops.infrastructure.persistence.IncidentRepository;
import dev.lanshi.aiops.infrastructure.security.Redactor;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.stereotype.Service;

/**
 * Change tracking and incident-to-change correlation.
 */
@Service
public final class ChangeService {

    private static final SecureRandom RANDOM = new SecureRandom();
    private final IncidentRepository repository;

    public ChangeService(IncidentRepository repository) {
        this.repository = repository;
    }

    public static Map<String, Object> toMap(
        ChangeRecordRecord record
    ) {
        var map = new LinkedHashMap<String, Object>();
        map.put("change_id", record.changeId());
        map.put("source", record.source());
        map.put("machine_id", record.machineId());
        map.put("service", record.service());
        map.put("summary", record.summary());
        map.put("details", record.details());
        map.put("external_id", record.externalId());
        map.put("changed_at", Timestamps.isoformatZ(record.changedAt()));
        map.put("created_by", record.createdBy());
        map.put("created_at", Timestamps.isoformatZ(record.createdAt()));
        return map;
    }

    public Map<String, Object> create(
        ChangeRecordCreate request,
        String actor
    ) {
        var machineId = request.machineId();
        if (
            machineId != null
                && !machineId.isEmpty()
                && repository.findMachineByMachineId(machineId).isEmpty()
                && repository.resolveMachineByIdentifier(machineId).isEmpty()
        ) {
            throw new ApiError(
                ErrorCode.MACHINE_NOT_FOUND,
                "Machine not found: " + machineId
            );
        }
        var now = Timestamps.utcNow();
        var random = new byte[5];
        RANDOM.nextBytes(random);
        var changeId = "CHG-" + now.atZone(ZoneOffset.UTC).getYear()
            + "-" + HexFormat.of().formatHex(random).toUpperCase();
        var actorText = actor == null ? "" : actor;
        if (actorText.length() > 128) {
            actorText = actorText.substring(0, 128);
        }
        @SuppressWarnings("unchecked")
        var details = (Map<String, Object>) Redactor.redactData(
            request.details() == null ? Map.of() : request.details()
        );
        var record = new ChangeRecordRecord(
            0,
            changeId,
            request.source().toLowerCase(java.util.Locale.ROOT),
            machineId,
            request.service(),
            request.summary(),
            details,
            request.externalId(),
            request.changedAt() == null ? now : request.changedAt(),
            actorText,
            now
        );
        repository.insertChangeRecord(record);
        return toMap(record);
    }

    public Map<String, Object> list(
        String machineId,
        String service,
        String source,
        Instant fromTime,
        Instant toTime,
        int limit,
        int offset
    ) {
        var page = repository.listChangeRecords(
            machineId,
            service,
            source,
            fromTime,
            toTime,
            limit,
            offset
        );
        var result = new LinkedHashMap<String, Object>();
        result.put(
            "items",
            page.items().stream().map(ChangeService::toMap).toList()
        );
        result.put("total", page.total());
        result.put("limit", limit);
        result.put("offset", offset);
        return result;
    }

    public Map<String, Object> relatedChanges(
        String incidentId,
        int windowMinutes
    ) {
        var incident = repository.findIncidentById(incidentId)
            .orElseThrow(() -> new ApiError(
                ErrorCode.INCIDENT_NOT_FOUND,
                "Incident not found: " + incidentId
            ));
        var reference = incident.occurredAt() == null
            ? incident.createdAt()
            : incident.occurredAt();
        int window = Math.max(1, windowMinutes);
        var windowStart = reference.minusSeconds(
            window * 60L
        );
        var rows = repository.listRelatedChangeRecords(
            incident.machineId(),
            incident.service(),
            windowStart,
            reference
        );
        var result = new LinkedHashMap<String, Object>();
        result.put("incident_id", incident.incidentId());
        result.put("machine_id", incident.machineId());
        result.put("service", incident.service());
        result.put("window_minutes", window);
        result.put("window_start", Timestamps.isoformatZ(windowStart));
        result.put("window_end", Timestamps.isoformatZ(reference));
        result.put(
            "items",
            rows.stream().map(ChangeService::toMap).toList()
        );
        result.put("total", rows.size());
        return result;
    }
}
