package dev.lanshi.aiops.application.knowledge;

import dev.lanshi.aiops.contracts.KnowledgeEntryCreate;
import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import dev.lanshi.aiops.domain.time.Timestamps;
import dev.lanshi.aiops.infrastructure.persistence.IncidentRepository;
import dev.lanshi.aiops.infrastructure.persistence.KnowledgeEntryRecord;
import dev.lanshi.aiops.infrastructure.security.Redactor;
import java.security.SecureRandom;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.stereotype.Service;

/**
 * Runbook knowledge base and incident postmortem drafts.
 */
@Service
public final class KnowledgeService {

    private static final SecureRandom RANDOM = new SecureRandom();
    private final IncidentRepository repository;

    public KnowledgeService(IncidentRepository repository) {
        this.repository = repository;
    }

    public static Map<String, Object> toMap(KnowledgeEntryRecord entry) {
        var map = new LinkedHashMap<String, Object>();
        map.put("entry_id", entry.entryId());
        map.put("kind", entry.kind());
        map.put("title", entry.title());
        map.put("service", entry.service());
        map.put("alert_name", entry.alertName());
        map.put("action", entry.action());
        map.put("summary", entry.summary());
        map.put("content", entry.content());
        map.put("status", entry.status());
        map.put("source_incident_id", entry.sourceIncidentId());
        map.put("created_by", entry.createdBy());
        map.put("approved_by", entry.approvedBy());
        map.put("created_at", Timestamps.isoformatZ(entry.createdAt()));
        map.put("updated_at", Timestamps.isoformatZ(entry.updatedAt()));
        return map;
    }

    public Map<String, Object> createEntry(
        KnowledgeEntryCreate request,
        String actor
    ) {
        var now = Timestamps.utcNow();
        var entryId = nextEntryId(now);
        var actorText = cropActor(actor);
        @SuppressWarnings("unchecked")
        var content = (Map<String, Object>) Redactor.redactData(
            request.content() == null ? Map.of() : request.content()
        );
        var record = new KnowledgeEntryRecord(
            0,
            entryId,
            request.kind(),
            request.title(),
            request.service(),
            request.alertName(),
            request.action(),
            Redactor.redactText(
                request.summary() == null ? "" : request.summary(),
                2000
            ),
            content,
            "draft",
            null,
            actorText,
            null,
            now,
            now
        );
        repository.insertKnowledgeEntry(record);
        return toMap(record);
    }

    public Map<String, Object> list(
        String service,
        String alertName,
        String status,
        String kind,
        int limit,
        int offset
    ) {
        var page = repository.listKnowledgeEntries(
            service,
            alertName,
            status,
            kind,
            limit,
            offset
        );
        var result = new LinkedHashMap<String, Object>();
        result.put(
            "items",
            page.items().stream().map(KnowledgeService::toMap).toList()
        );
        result.put("total", page.total());
        result.put("limit", limit);
        result.put("offset", offset);
        return result;
    }

    public Map<String, Object> get(String entryId) {
        return toMap(find(entryId));
    }

    public Map<String, Object> approve(String entryId, String actor) {
        var entry = find(entryId);
        if ("approved".equals(entry.status())) {
            return toMap(entry);
        }
        if (!"draft".equals(entry.status())) {
            throw new ApiError(
                ErrorCode.INVALID_STATE_TRANSITION,
                "Knowledge entry cannot be approved from " + entry.status()
            );
        }
        var now = Timestamps.utcNow();
        var approvedBy = cropActor(actor);
        repository.updateKnowledgeEntryApproval(
            entryId,
            "approved",
            approvedBy,
            now
        );
        return toMap(
            new KnowledgeEntryRecord(
                entry.id(),
                entry.entryId(),
                entry.kind(),
                entry.title(),
                entry.service(),
                entry.alertName(),
                entry.action(),
                entry.summary(),
                entry.content(),
                "approved",
                entry.sourceIncidentId(),
                entry.createdBy(),
                approvedBy,
                entry.createdAt(),
                now
            )
        );
    }

    public Map<String, Object> generatePostmortem(
        String incidentId,
        String actor
    ) {
        var incident = repository.findIncidentById(incidentId)
            .orElseThrow(() -> new ApiError(
                ErrorCode.INCIDENT_NOT_FOUND,
                "Incident not found: " + incidentId
            ));
        if (!"CLOSED".equals(incident.status())) {
            throw new ApiError(
                ErrorCode.INVALID_STATE_TRANSITION,
                "Postmortem can only be generated for a CLOSED incident"
            );
        }
        var existing = repository.findKnowledgeBySourceIncident(
            incidentId,
            "postmortem"
        );
        if (existing.isPresent()) {
            var result = toMap(existing.get());
            result.put("idempotent", true);
            return result;
        }
        var timeline = new ArrayList<Map<String, Object>>();
        for (var event : repository.listEvents(incidentId)) {
            var item = new LinkedHashMap<String, Object>();
            item.put("event_type", event.eventType());
            item.put("stage", event.stage());
            item.put("operator", event.operator());
            item.put(
                "created_at",
                Timestamps.isoformatZ(event.createdAt())
            );
            item.put("input", event.input());
            item.put("output", event.output());
            timeline.add(item);
        }
        var alert = incident.alert() == null
            ? Map.<String, Object>of()
            : incident.alert();
        var diagnosis = incident.aiDiagnosis() == null
            ? Map.<String, Object>of()
            : incident.aiDiagnosis();
        var guidance = incident.triageGuidance() == null
            ? Map.<String, Object>of()
            : incident.triageGuidance();
        var resolution = incident.resolution() == null
            ? Map.<String, Object>of()
            : incident.resolution();
        var alertName = alert.get("alert_name") instanceof String name
                && !name.isEmpty()
            ? name.length() > 128 ? name.substring(0, 128) : name
            : null;
        var now = Timestamps.utcNow();
        var content = new LinkedHashMap<String, Object>();
        content.put("incident_id", incident.incidentId());
        content.put("status", incident.status());
        content.put("service", incident.service());
        content.put("target", incident.target());
        content.put("machine_id", incident.machineId());
        content.put("severity", incident.severity());
        content.put("alert", alert);
        content.put("ai_diagnosis", diagnosis);
        content.put("triage_guidance", guidance);
        content.put("resolution", resolution);
        content.put("timeline", timeline);
        content.put(
            "generated_at",
            Timestamps.isoformatZ(now)
        );
        var proposed = diagnosis.get("proposed_action");
        String action = proposed instanceof String text
                && !text.isEmpty()
            ? text.length() > 128 ? text.substring(0, 128) : text
            : null;
        var summarySource = resolution.get("summary") instanceof String text
                && !text.isEmpty()
            ? text
            : diagnosis.get("diagnosis") instanceof String text
                ? text
                : "";
        var title = "Postmortem " + incident.incidentId()
            + " — " + incident.service();
        if (title.length() > 256) {
            title = title.substring(0, 256);
        }
        @SuppressWarnings("unchecked")
        var redactedContent = (Map<String, Object>) Redactor.redactData(
            content
        );
        var entry = new KnowledgeEntryRecord(
            0,
            nextEntryId(now),
            "postmortem",
            title,
            incident.service(),
            alertName,
            action,
            Redactor.redactText(summarySource, 2000),
            redactedContent,
            "draft",
            incidentId,
            cropActor(actor),
            null,
            now,
            now
        );
        repository.insertKnowledgeEntry(entry);
        var result = toMap(entry);
        result.put("idempotent", false);
        return result;
    }

    private KnowledgeEntryRecord find(String entryId) {
        return repository.findKnowledgeEntry(entryId)
            .orElseThrow(() -> new ApiError(
                ErrorCode.NOT_FOUND,
                "Knowledge entry not found: " + entryId
            ));
    }

    private static String nextEntryId(java.time.Instant now) {
        var random = new byte[5];
        RANDOM.nextBytes(random);
        return "KB-" + now.atZone(ZoneOffset.UTC).getYear()
            + "-" + HexFormat.of().formatHex(random).toUpperCase();
    }

    private static String cropActor(String actor) {
        var text = actor == null ? "" : actor;
        return text.length() > 128
            ? text.substring(0, 128)
            : text;
    }
}
