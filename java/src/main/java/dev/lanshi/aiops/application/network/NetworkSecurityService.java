package dev.lanshi.aiops.application.network;

import dev.lanshi.aiops.contracts.CollectedNetworkEvent;
import dev.lanshi.aiops.contracts.NetworkAttackDailyCreate;
import dev.lanshi.aiops.contracts.NetworkAttackReportCreate;
import dev.lanshi.aiops.contracts.NetworkBlockRuleCreate;
import dev.lanshi.aiops.contracts.NetworkSecurityEventCreate;
import dev.lanshi.aiops.contracts.NetworkSecurityEventStatusRequest;
import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import dev.lanshi.aiops.domain.time.Timestamps;
import dev.lanshi.aiops.domain.network.IpAddresses;
import dev.lanshi.aiops.infrastructure.persistence.Database;
import dev.lanshi.aiops.infrastructure.persistence.IdentityRepository;
import dev.lanshi.aiops.infrastructure.persistence.MachineRepository;
import dev.lanshi.aiops.infrastructure.persistence.NetworkAttackDailyStatRecord;
import dev.lanshi.aiops.infrastructure.persistence.NetworkBlockRuleRecord;
import dev.lanshi.aiops.infrastructure.persistence.NetworkSecurityEventRecord;
import dev.lanshi.aiops.infrastructure.persistence.NetworkSecurityRepository;
import dev.lanshi.aiops.infrastructure.persistence.InventorySnapshotRecord;
import dev.lanshi.aiops.infrastructure.persistence.MachineInventoryRecord;
import dev.lanshi.aiops.infrastructure.persistence.MachineRecord;
import dev.lanshi.aiops.infrastructure.security.ApprovalParamsHash;
import dev.lanshi.aiops.infrastructure.security.Redactor;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.springframework.stereotype.Service;

/**
 * Daily network attack report ingestion and aggregation queries.
 */
@Service
public final class NetworkSecurityService {

    private static final Map<String, Integer> SEVERITY_RANK = Map.of(
        "critical",
        5,
        "high",
        4,
        "medium",
        3,
        "warning",
        3,
        "low",
        2,
        "info",
        1
    );
    private static final java.security.SecureRandom RANDOM =
        new java.security.SecureRandom();
    private static final Map<String, Set<String>> EVENT_STATUS_TRANSITIONS = Map.of(
        "open",
        Set.of("acknowledged", "mitigated", "closed", "false_positive"),
        "acknowledged",
        Set.of("mitigated", "closed", "false_positive"),
        "mitigated",
        Set.of("closed"),
        "closed",
        Set.of(),
        "false_positive",
        Set.of()
    );
    private static final Set<String> BLOCK_STATUSES = Set.of(
        "proposed",
        "active",
        "expired",
        "revoked"
    );
    private static final String ENFORCEMENT_MODE =
        "requires_registered_action_job";
    private static final String ENFORCEMENT_NOTE =
        "Platform records only; apply via an approved registered Action and Job, "
            + "never through automatic firewall changes.";

    private final Database database;
    private final NetworkSecurityRepository repository;
    private final MachineRepository machineRepository;
    private final IdentityRepository identityRepository;

    public NetworkSecurityService(
        Database database,
        NetworkSecurityRepository repository,
        MachineRepository machineRepository,
        IdentityRepository identityRepository
    ) {
        this.database = database;
        this.repository = repository;
        this.machineRepository = machineRepository;
        this.identityRepository = identityRepository;
    }

    // ------------------------------------------------------------------ ingestion

    public Map<String, Object> recordAttackReport(
        String machineId,
        NetworkAttackReportCreate payload,
        String actor,
        String actorRole,
        String requestId
    ) {
        return database.inTransaction(() -> {
            var machine = findMachine(machineId);
            var now = Timestamps.utcNow();
            int dailyCreated = 0;
            int dailyUpdated = 0;
            var collectedBy = actor.length() > 128
                ? actor.substring(0, 128)
                : actor;
            for (var item : payload.daily()) {
                var existing = repository.findAttackStat(
                    machine.machineId(),
                    item.day()
                );
                var topSources = new ArrayList<Map<String, Object>>();
                for (var source : item.topSources()) {
                    topSources.add(
                        mapOf("ip", source.ip(), "count", source.count())
                    );
                }
                var record = new NetworkAttackDailyStatRecord(
                    existing.map(NetworkAttackDailyStatRecord::id).orElse(0L),
                    machine.machineId(),
                    item.day(),
                    item.attempts() == null ? 0 : item.attempts(),
                    item.blocked() == null ? 0 : item.blocked(),
                    item.uniqueSources() == null ? 0 : item.uniqueSources(),
                    item.uniqueBlockedSources() == null
                        ? 0
                        : item.uniqueBlockedSources(),
                    List.copyOf(topSources),
                    List.copyOf(item.sourceIps()),
                    mapIntInt(item.byType()),
                    mapIntInt(item.bySensor()),
                    mapIntInt(item.byAction()),
                    payload.source(),
                    collectedBy,
                    payload.collectedAt(),
                    now
                );
                if (existing.isEmpty()) {
                    repository.insertAttackStat(record);
                    dailyCreated++;
                } else {
                    repository.updateAttackStat(record);
                    dailyUpdated++;
                }
            }
            int eventsCreated = 0;
            int eventsUpdated = 0;
            for (var collected : payload.events()) {
                if (
                    ingestCollectedEvent(
                        machine.machineId(),
                        payload.source(),
                        collected,
                        actor,
                        now
                    )
                ) {
                    eventsCreated++;
                } else {
                    eventsUpdated++;
                }
            }
            int attemptsTotal = 0;
            int blockedTotal = 0;
            NetworkAttackDailyCreate latestDaily = null;
            for (var item : payload.daily()) {
                attemptsTotal += item.attempts() == null ? 0 : item.attempts();
                blockedTotal += item.blocked() == null ? 0 : item.blocked();
                if (
                    latestDaily == null
                        || item.day().isAfter(latestDaily.day())
                ) {
                    latestDaily = item;
                }
            }
            long auditEventId = identityRepository.insertPlatformAuditEvent(
                actor,
                actorRole,
                "network_attack_report_ingested",
                "machine",
                machine.machineId(),
                mapOf(
                    "source",
                    payload.source(),
                    "collected_at",
                    Timestamps.isoformatZ(payload.collectedAt()),
                    "window_days",
                    payload.windowDays(),
                    "daily_created",
                    dailyCreated,
                    "daily_updated",
                    dailyUpdated,
                    "events_created",
                    eventsCreated,
                    "events_updated",
                    eventsUpdated,
                    "attempts_total",
                    attemptsTotal,
                    "blocked_total",
                    blockedTotal,
                    "latest_day",
                    latestDaily == null ? null : latestDaily.day().toString(),
                    "latest_unique_sources",
                    latestDaily == null ? null : latestDaily.uniqueSources()
                ),
                requestId,
                now
            );
            var result = new LinkedHashMap<String, Object>();
            result.put("machine_id", machine.machineId());
            result.put("source", payload.source());
            result.put("recorded_at", Timestamps.isoformatZ(now));
            result.put("daily_created", dailyCreated);
            result.put("daily_updated", dailyUpdated);
            result.put("events_created", eventsCreated);
            result.put("events_updated", eventsUpdated);
            result.put(
                "totals",
                mapOf(
                    "attempts",
                    attemptsTotal,
                    "blocked",
                    blockedTotal,
                    "days",
                    payload.daily().size()
                )
            );
            result.put("audit_event_id", auditEventId);
            return result;
        });
    }

    private boolean ingestCollectedEvent(
        String machineId,
        String source,
        CollectedNetworkEvent collected,
        String actor,
        Instant now
    ) {
        var fingerprint = fingerprintOf(collected.sensor(), collected.externalId());
        var existing = repository.findEventByFingerprint(fingerprint);
        var details = redactMap(
            mapOf(
                "external_id",
                collected.externalId(),
                "collected",
                true,
                "machine_id",
                machineId
            ),
            collected.details()
        );
        if (existing.isEmpty()) {
            var occurredAt = collected.occurredAt();
            var record = new NetworkSecurityEventRecord(
                0,
                "NSE-" + now.atZone(ZoneOffset.UTC).getYear() + "-"
                    + randomHex(5).toUpperCase(),
                collected.externalId(),
                fingerprint,
                source.length() > 32 ? source.substring(0, 32) : source,
                collected.sensor(),
                Redactor.redactText(collected.eventType(), 128),
                collected.severity(),
                "blocked".equals(collected.action())
                    ? "mitigated"
                    : "open",
                collected.action(),
                collected.srcIp(),
                collected.dstIp(),
                collected.dstPort(),
                collected.protocol(),
                null,
                machineId,
                machineId,
                details,
                occurredAt,
                occurredAt,
                occurredAt,
                Math.max(
                    1,
                    collected.occurrences() == null
                        ? 1
                        : collected.occurrences()
                ),
                null,
                null,
                actor.length() > 128 ? actor.substring(0, 128) : actor,
                null,
                null,
                null,
                now,
                now
            );
            repository.insertEvent(record);
            return true;
        }
        var previous = existing.get();
        int maxOccurrences = Math.max(
            previous.occurrences(),
            Math.max(
                1,
                collected.occurrences() == null ? 1 : collected.occurrences()
            )
        );
        var lastSeen = previous.lastSeenAt().isAfter(collected.occurredAt())
            ? previous.lastSeenAt()
            : collected.occurredAt();
        var severity = severityRank(collected.severity())
            > severityRank(previous.severity())
            ? collected.severity()
            : previous.severity();
        repository.updateEventAggregation(
            previous.id(),
            maxOccurrences,
            lastSeen,
            severity,
            details,
            now
        );
        return false;
    }

    // ------------------------------------------------------------------ queries

    public Map<String, Object> ingestEvent(
        NetworkSecurityEventCreate data,
        String source,
        String actor,
        String actorRole,
        String requestId
    ) {
        return database.inTransaction(() -> {
            var now = Timestamps.utcNow();
            var occurredAt = data.occurredAt() == null
                ? now
                : data.occurredAt();
            if (data.machineId() != null && !data.machineId().isEmpty()) {
                findMachine(data.machineId());
            }
            var fingerprint = manualEventFingerprint(data, occurredAt);
            var existing = repository.findEventByFingerprint(fingerprint);
            if (existing.isPresent()) {
                var previous = existing.get();
                var newMachineId = previous.machineId() == null
                        && data.machineId() != null
                        && !data.machineId().isEmpty()
                    ? data.machineId()
                    : previous.machineId();
                var severity = severityRank(data.severity())
                        > severityRank(previous.severity())
                    ? data.severity()
                    : previous.severity();
                var lastSeen = previous.lastSeenAt().isAfter(occurredAt)
                    ? previous.lastSeenAt()
                    : occurredAt;
                var updated = previous.withAggregation(
                    previous.occurrences() + 1,
                    lastSeen,
                    newMachineId,
                    severity,
                    now
                );
                repository.updateEvent(updated);
                var result = new LinkedHashMap<String, Object>();
                result.put("event", eventToMap(updated));
                result.put("event_id", updated.eventId());
                result.put("created", false);
                result.put("duplicate", true);
                result.put("deduplicated", true);
                return result;
            }
            var ruleId = data.ruleId() == null
                ? null
                : Redactor.redactText(data.ruleId(), 128);
            var target = data.target() == null
                ? null
                : Redactor.redactText(data.target(), 256);
            var details = redactMap(
                Map.of(),
                data.details()
            );
            var record = new NetworkSecurityEventRecord(
                0,
                "NSE-" + now.atZone(ZoneOffset.UTC).getYear() + "-"
                    + randomHex(5).toUpperCase(),
                data.externalId(),
                fingerprint,
                source.length() > 32 ? source.substring(0, 32) : source,
                data.sensor(),
                Redactor.redactText(data.eventType(), 128),
                data.severity(),
                "open",
                data.action(),
                data.srcIp(),
                data.dstIp(),
                data.dstPort(),
                data.protocol(),
                ruleId,
                data.machineId(),
                target,
                details,
                occurredAt,
                occurredAt,
                now,
                1,
                null,
                null,
                actor.length() > 128 ? actor.substring(0, 128) : actor,
                null,
                null,
                null,
                now,
                now
            );
            repository.insertEvent(record);
            var inserted = repository
                .findEventByEventId(record.eventId())
                .orElseThrow(() -> new IllegalStateException("Event insert failed"));
            identityRepository.insertPlatformAuditEvent(
                actor,
                actorRole,
                "network_security_event_ingested",
                "network_security_event",
                inserted.eventId(),
                mapOf(
                    "source",
                    inserted.source(),
                    "sensor",
                    inserted.sensor(),
                    "event_type",
                    inserted.eventType(),
                    "severity",
                    inserted.severity(),
                    "action",
                    inserted.action(),
                    "machine_id",
                    inserted.machineId(),
                    "src_ip",
                    inserted.srcIp(),
                    "dst_ip",
                    inserted.dstIp(),
                    "dst_port",
                    inserted.dstPort()
                ),
                requestId,
                now
            );
            var result = new LinkedHashMap<String, Object>();
            result.put("event", eventToMap(inserted));
            result.put("event_id", inserted.eventId());
            result.put("created", true);
            result.put("duplicate", false);
            result.put("deduplicated", false);
            return result;
        });
    }

    public Map<String, Object> getEvent(String eventId) {
        return eventToMap(findEvent(eventId));
    }

    public Map<String, Object> attachIncident(
        String eventId,
        String incidentId,
        String actor,
        String actorRole,
        String requestId
    ) {
        return database.inTransaction(() -> {
            var event = findEvent(eventId);
            if (incidentId.equals(event.incidentId())) {
                var idempotent = eventToMap(event);
                idempotent.put("idempotent", true);
                return idempotent;
            }
            if (event.incidentId() != null && !event.incidentId().isEmpty()) {
                throw new ApiError(
                    ErrorCode.CONFLICT,
                    "Network security event is already linked to another incident",
                    Map.of("incident_id", event.incidentId())
                );
            }
            var now = Timestamps.utcNow();
            var updated = event.withIncident(incidentId, now);
            repository.updateEvent(updated);
            identityRepository.insertPlatformAuditEvent(
                actor,
                actorRole,
                "network_security_event_linked_incident",
                "network_security_event",
                updated.eventId(),
                mapOf("incident_id", incidentId),
                requestId,
                now
            );
            var result = eventToMap(updated);
            result.put("idempotent", false);
            return result;
        });
    }

    public Map<String, Object> updateEventStatus(
        String eventId,
        NetworkSecurityEventStatusRequest payload,
        String actor,
        String actorRole,
        String requestId
    ) {
        return database.inTransaction(() -> {
            var event = findEvent(eventId);
            var previous = event.status();
            var target = payload.status();
            if (target.equals(previous)) {
                var result = eventToMap(event);
                result.put("previous_status", previous);
                result.put("idempotent", true);
                return result;
            }
            var allowed = EVENT_STATUS_TRANSITIONS.getOrDefault(
                previous,
                Set.of()
            );
            if (!allowed.contains(target)) {
                throw new ApiError(
                    ErrorCode.INVALID_STATE_TRANSITION,
                    "Network security event cannot transition from "
                        + previous
                        + " to "
                        + target
                );
            }
            var now = Timestamps.utcNow();
            var note = payload.note() == null
                ? null
                : Redactor.redactText(payload.note(), 1000);
            var updated = event.withStatus(
                target,
                note,
                now,
                actor.length() > 128 ? actor.substring(0, 128) : actor,
                target.equals("acknowledged"),
                target.equals("closed") || target.equals("false_positive")
            );
            repository.updateEvent(updated);
            identityRepository.insertPlatformAuditEvent(
                actor,
                actorRole,
                "network_security_event_status_changed",
                "network_security_event",
                updated.eventId(),
                mapOf(
                    "from",
                    previous,
                    "to",
                    target,
                    "note",
                    updated.statusNote()
                ),
                requestId,
                now
            );
            var result = eventToMap(updated);
            result.put("previous_status", previous);
            result.put("idempotent", false);
            return result;
        });
    }

    // ------------------------------------------------------------------ block list

    public Map<String, Object> createBlockRule(
        NetworkBlockRuleCreate payload,
        String actor,
        String actorRole,
        String requestId,
        List<String> machineIds
    ) {
        return database.inTransaction(() -> {
            var now = Timestamps.utcNow();
            var canonical = canonicalIndicator(payload.indicator());
            if (payload.expiresAt() != null && !payload.expiresAt().isAfter(now)) {
                throw new ApiError(
                    ErrorCode.VALIDATION_ERROR,
                    "expires_at must be in the future"
                );
            }
            if (payload.sourceEventId() != null && !payload.sourceEventId().isEmpty()) {
                var sourceEvent = findEvent(payload.sourceEventId());
                if (
                    machineIds != null
                        && !machineIds.contains(sourceEvent.machineId())
                ) {
                    throw new ApiError(
                        ErrorCode.FORBIDDEN,
                        "Source event is outside the user's machine scope",
                        Map.of("event_id", sourceEvent.eventId())
                    );
                }
            }
            for (var existing : repository.listBlockRules()) {
                if (
                    existing.indicator().equals(canonical.indicator())
                        && (
                            "proposed".equals(existing.status())
                                || "active".equals(existing.status())
                        )
                        && !"expired".equals(
                            blockEffectiveStatus(existing, now)
                        )
                ) {
                    throw new ApiError(
                        ErrorCode.CONFLICT,
                        "An active or proposed block rule already exists for "
                            + canonical.indicator(),
                        Map.of("rule_id", existing.ruleId())
                    );
                }
            }
            var record = new NetworkBlockRuleRecord(
                0,
                "NBR-" + now.atZone(ZoneOffset.UTC).getYear() + "-"
                    + randomHex(5).toUpperCase(),
                canonical.indicator(),
                canonical.type(),
                Redactor.redactText(payload.reason(), 500),
                payload.sourceEventId(),
                "proposed",
                actor.length() > 128 ? actor.substring(0, 128) : actor,
                null,
                now,
                null,
                payload.expiresAt(),
                null,
                null,
                now
            );
            repository.insertBlockRule(record);
            var inserted = repository
                .findBlockRule(record.ruleId())
                .orElseThrow(() -> new IllegalStateException("Block rule insert failed"));
            identityRepository.insertPlatformAuditEvent(
                actor,
                actorRole,
                "network_block_rule_created",
                "network_block_rule",
                inserted.ruleId(),
                mapOf(
                    "indicator",
                    inserted.indicator(),
                    "indicator_type",
                    inserted.indicatorType(),
                    "reason",
                    inserted.reason(),
                    "source_event_id",
                    inserted.sourceEventId(),
                    "expires_at",
                    Timestamps.isoformatZ(inserted.expiresAt()),
                    "status",
                    inserted.status()
                ),
                requestId,
                now
            );
            var result = blockRuleToMap(inserted, now);
            result.put("idempotent", false);
            return result;
        });
    }

    public Map<String, Object> listBlockRules(
        String status,
        String indicator,
        int limit,
        int offset
    ) {
        var now = Timestamps.utcNow();
        var rows = repository.listBlockRules();
        String canonicalIndicator = null;
        if (indicator != null && !indicator.isBlank()) {
            canonicalIndicator = canonicalIndicator(indicator).indicator();
        }
        var targetStatus = status == null || status.isBlank()
            ? null
            : status.strip().toLowerCase();
        if (targetStatus != null && !BLOCK_STATUSES.contains(targetStatus)) {
            throw new ApiError(
                ErrorCode.VALIDATION_ERROR,
                "Unknown block rule status: " + targetStatus
            );
        }
        var filtered = new ArrayList<Map<String, Object>>();
        for (var row : rows) {
            var item = blockRuleToMap(row, now);
            if (
                canonicalIndicator != null
                    && !row.indicator().equals(canonicalIndicator)
            ) {
                continue;
            }
            if (
                targetStatus != null
                    && !targetStatus.equals(item.get("effective_status"))
            ) {
                continue;
            }
            filtered.add(item);
        }
        int cappedLimit = Math.max(1, Math.min(limit, 200));
        int cappedOffset = Math.max(0, offset);
        int from = Math.min(cappedOffset, filtered.size());
        int to = Math.min(from + cappedLimit, filtered.size());
        var page = List.copyOf(filtered.subList(from, to));
        var result = new LinkedHashMap<String, Object>();
        result.put("items", page);
        result.put("rules", page);
        result.put("total", filtered.size());
        result.put("limit", cappedLimit);
        result.put("offset", cappedOffset);
        return result;
    }

    public Map<String, Object> getBlockRule(String ruleId) {
        return blockRuleToMap(findBlockRule(ruleId), Timestamps.utcNow());
    }

    public Map<String, Object> approveBlockRule(
        String ruleId,
        String actor,
        String actorRole,
        String requestId
    ) {
        return database.inTransaction(() -> {
            var rule = findBlockRule(ruleId);
            var now = Timestamps.utcNow();
            var effective = blockEffectiveStatus(rule, now);
            if ("active".equals(effective)) {
                var result = blockRuleToMap(rule, now);
                result.put("idempotent", true);
                return result;
            }
            if ("expired".equals(effective)) {
                throw new ApiError(
                    ErrorCode.INVALID_STATE_TRANSITION,
                    "Expired block rule cannot be approved"
                );
            }
            if (!"proposed".equals(rule.status())) {
                throw new ApiError(
                    ErrorCode.INVALID_STATE_TRANSITION,
                    "Block rule cannot be approved from " + rule.status()
                );
            }
            var updated = rule.withApproved(actor, now);
            repository.updateBlockRule(updated);
            identityRepository.insertPlatformAuditEvent(
                actor,
                actorRole,
                "network_block_rule_approved",
                "network_block_rule",
                updated.ruleId(),
                mapOf(
                    "indicator",
                    updated.indicator(),
                    "approved_by",
                    updated.approvedBy(),
                    "expires_at",
                    Timestamps.isoformatZ(updated.expiresAt()),
                    "enforcement",
                    ENFORCEMENT_MODE
                ),
                requestId,
                now
            );
            var result = blockRuleToMap(updated, now);
            result.put("idempotent", false);
            return result;
        });
    }

    public Map<String, Object> revokeBlockRule(
        String ruleId,
        String actor,
        String actorRole,
        String requestId
    ) {
        return database.inTransaction(() -> {
            var rule = findBlockRule(ruleId);
            var now = Timestamps.utcNow();
            if ("revoked".equals(rule.status())) {
                var result = blockRuleToMap(rule, now);
                result.put("idempotent", true);
                return result;
            }
            if (
                !"proposed".equals(rule.status())
                    && !"active".equals(rule.status())
            ) {
                throw new ApiError(
                    ErrorCode.INVALID_STATE_TRANSITION,
                    "Block rule cannot be revoked from " + rule.status()
                );
            }
            var updated = rule.withRevoked(actor, now);
            repository.updateBlockRule(updated);
            identityRepository.insertPlatformAuditEvent(
                actor,
                actorRole,
                "network_block_rule_revoked",
                "network_block_rule",
                updated.ruleId(),
                mapOf(
                    "indicator",
                    updated.indicator(),
                    "revoked_by",
                    updated.revokedBy()
                ),
                requestId,
                now
            );
            var result = blockRuleToMap(updated, now);
            result.put("idempotent", false);
            return result;
        });
    }

    // ------------------------------------------------------------------ exposure / findings / drift

    public Map<String, Object> listExposure(
        List<String> machineIds,
        int limit,
        int offset
    ) {
        var machines = scopedMachines(machineIds);
        int total = machines.size();
        int cappedLimit = Math.max(1, Math.min(limit, 200));
        int cappedOffset = Math.max(0, offset);
        int from = Math.min(cappedOffset, total);
        int to = Math.min(from + cappedLimit, total);
        var page = machines.subList(from, to);
        var now = Timestamps.utcNow();
        var items = new ArrayList<Map<String, Object>>();
        for (var machine : page) {
            var inventory = machineRepository
                .findInventory(machine.machineId())
                .orElse(null);
            var report = inventory != null && inventory.report() != null
                ? inventory.report()
                : Map.<String, Object>of();
            var catalog = NetworkExposureAnalyzer.extractNetworkCatalog(report);
            var counts = new LinkedHashMap<String, Object>();
            for (var section : NetworkExposureAnalyzer.NETWORK_CATALOG_SECTIONS) {
                counts.put(section, catalog.get(section).size());
            }
            var findings = inventory == null
                ? List.<Map<String, Object>>of()
                : NetworkExposureAnalyzer.collectMachineFindings(
                    machine.machineId(),
                    report,
                    inventory.receivedAt(),
                    now
                );
            int highRisk = (int) findings.stream().filter(finding -> {
                var severity = String.valueOf(finding.get("severity"));
                return "critical".equals(severity) || "high".equals(severity);
            }).count();
            var item = new LinkedHashMap<String, Object>();
            item.put("machine_id", machine.machineId());
            item.put("name", machine.name());
            item.put("address", machine.address());
            item.put("environment", machine.environment());
            item.put("enabled", machine.enabled());
            item.put("available", inventory != null);
            item.put(
                "inventory_received_at",
                inventory == null
                    ? null
                    : Timestamps.isoformatZ(inventory.receivedAt())
            );
            item.put("counts", counts);
            item.put(
                "finding_counts",
                mapOf("total", findings.size(), "high_risk", highRisk)
            );
            items.add(item);
        }
        var result = new LinkedHashMap<String, Object>();
        result.put("items", items);
        result.put("machines", items);
        result.put("total", total);
        result.put("limit", cappedLimit);
        result.put("offset", cappedOffset);
        return result;
    }

    public Map<String, Object> getExposure(String machineId) {
        var machine = findMachineFull(machineId);
        var inventory = machineRepository
            .findInventory(machine.machineId())
            .orElse(null);
        var result = new LinkedHashMap<String, Object>();
        result.put("machine_id", machine.machineId());
        result.put("name", machine.name());
        result.put("address", machine.address());
        if (inventory == null) {
            result.put("available", false);
            result.put("inventory_received_at", null);
            var sections = new LinkedHashMap<String, Object>();
            var counts = new LinkedHashMap<String, Object>();
            for (var section : NetworkExposureAnalyzer.NETWORK_CATALOG_SECTIONS) {
                sections.put(section, List.of());
                counts.put(section, 0);
            }
            result.put("sections", sections);
            result.put("counts", counts);
            result.put("findings", List.of());
            return result;
        }
        var report = inventory.report() == null
            ? Map.<String, Object>of()
            : inventory.report();
        var catalog = NetworkExposureAnalyzer.extractNetworkCatalog(report);
        var counts = new LinkedHashMap<String, Object>();
        for (var section : NetworkExposureAnalyzer.NETWORK_CATALOG_SECTIONS) {
            counts.put(section, catalog.get(section).size());
        }
        result.put("environment", machine.environment());
        result.put("available", true);
        result.put(
            "inventory_received_at",
            Timestamps.isoformatZ(inventory.receivedAt())
        );
        result.put("sections", catalog);
        result.put("counts", counts);
        result.put(
            "findings",
            NetworkExposureAnalyzer.collectMachineFindings(
                machine.machineId(),
                report,
                inventory.receivedAt(),
                Timestamps.utcNow()
            )
        );
        return result;
    }

    public Map<String, Object> listFindings(
        List<String> machineIds,
        String machineId,
        String severity,
        String kind,
        int limit,
        int offset
    ) {
        List<MachineRecord> machines;
        if (machineId != null && !machineId.isBlank()) {
            var machine = findMachineFull(machineId);
            if (machineIds != null && !machineIds.contains(machine.machineId())) {
                throw new ApiError(
                    ErrorCode.FORBIDDEN,
                    "Machine is outside the user's machine scope",
                    Map.of("machine_id", machineId)
                );
            }
            machines = List.of(machine);
        } else {
            machines = scopedMachines(machineIds);
        }
        var inventories = new LinkedHashMap<String, MachineInventoryRecord>();
        for (var machine : machines) {
            machineRepository
                .findInventory(machine.machineId())
                .ifPresent(inventory ->
                    inventories.put(machine.machineId(), inventory)
                );
        }
        var now = Timestamps.utcNow();
        var severityFilter = severity == null || severity.isBlank()
            ? null
            : severity.strip().toLowerCase();
        var kindFilter = kind == null || kind.isBlank()
            ? null
            : kind.strip().toLowerCase();
        var findings = new ArrayList<Map<String, Object>>();
        for (var machine : machines) {
            var inventory = inventories.get(machine.machineId());
            if (inventory == null) {
                continue;
            }
            var report = inventory.report() == null
                ? Map.<String, Object>of()
                : inventory.report();
            for (var finding : NetworkExposureAnalyzer.collectMachineFindings(
                machine.machineId(),
                report,
                inventory.receivedAt(),
                now
            )) {
                if (
                    severityFilter != null
                        && !severityFilter.equals(finding.get("severity"))
                ) {
                    continue;
                }
                if (kindFilter != null && !kindFilter.equals(finding.get("kind"))) {
                    continue;
                }
                findings.add(finding);
            }
        }
        findings.sort(
            java.util.Comparator.comparingInt(
                (Map<String, Object> item) ->
                    -NetworkExposureAnalyzer.severityRank(
                        String.valueOf(item.get("severity"))
                    )
            )
                .thenComparing(item -> String.valueOf(item.get("machine_id")))
                .thenComparing(item -> String.valueOf(item.get("kind")))
                .thenComparing(item -> String.valueOf(item.get("key")))
        );
        int cappedLimit = Math.max(1, Math.min(limit, 200));
        int cappedOffset = Math.max(0, offset);
        int from = Math.min(cappedOffset, findings.size());
        int to = Math.min(from + cappedLimit, findings.size());
        var page = List.copyOf(findings.subList(from, to));
        var result = new LinkedHashMap<String, Object>();
        result.put("items", page);
        result.put("findings", page);
        result.put("total", findings.size());
        result.put("limit", cappedLimit);
        result.put("offset", cappedOffset);
        return result;
    }

    public Map<String, Object> getDrift(
        String machineId,
        Long fromSnapshotId,
        Long toSnapshotId
    ) {
        var machine = findMachineFull(machineId);
        var rows = machineRepository.listInventorySnapshots(
            machine.machineId(),
            100000,
            0
        );
        if (rows.isEmpty()) {
            throw new ApiError(
                ErrorCode.NOT_FOUND,
                "No inventory snapshots available for machine: " + machineId
            );
        }
        var byId = new LinkedHashMap<Long, InventorySnapshotRecord>();
        for (var row : rows) {
            byId.put(row.id(), row);
        }
        InventorySnapshotRecord target;
        if (toSnapshotId != null) {
            target = byId.get(toSnapshotId);
            if (target == null) {
                throw new ApiError(
                    ErrorCode.NOT_FOUND,
                    "Inventory snapshot not found: " + machineId + "/"
                        + toSnapshotId
                );
            }
        } else {
            target = rows.get(0);
        }
        InventorySnapshotRecord previous;
        if (fromSnapshotId != null) {
            previous = byId.get(fromSnapshotId);
            if (previous == null) {
                throw new ApiError(
                    ErrorCode.NOT_FOUND,
                    "Inventory snapshot not found: " + machineId + "/"
                        + fromSnapshotId
                );
            }
        } else {
            int index = 0;
            while (index < rows.size() && rows.get(index).id() != target.id()) {
                index++;
            }
            previous = index + 1 < rows.size() ? rows.get(index + 1) : null;
        }
        var result = new LinkedHashMap<String, Object>();
        result.put("machine_id", machine.machineId());
        if (previous == null) {
            result.put("available", false);
            result.put("from_snapshot_id", null);
            result.put("to_snapshot_id", target.id());
            result.put("sections", Map.of());
            result.put("drift", false);
            result.put("network_drift", false);
            return result;
        }
        var before = NetworkExposureAnalyzer.extractNetworkCatalog(
            previous.report() == null ? Map.of() : previous.report()
        );
        var after = NetworkExposureAnalyzer.extractNetworkCatalog(
            target.report() == null ? Map.of() : target.report()
        );
        var sections = new LinkedHashMap<String, Object>();
        boolean anyDrift = false;
        for (var section : NetworkExposureAnalyzer.NETWORK_CATALOG_SECTIONS) {
            var beforeItems = canonicalCatalogMap(section, before.get(section));
            var afterItems = canonicalCatalogMap(section, after.get(section));
            var addedKeys = new java.util.TreeSet<>(
                difference(afterItems.keySet(), beforeItems.keySet())
            );
            var removedKeys = new java.util.TreeSet<>(
                difference(beforeItems.keySet(), afterItems.keySet())
            );
            var commonKeys = new java.util.TreeSet<>(
                intersection(beforeItems.keySet(), afterItems.keySet())
            );
            var added = new ArrayList<Object>();
            for (var key : addedKeys) {
                added.add(afterItems.get(key));
            }
            var removed = new ArrayList<Object>();
            for (var key : removedKeys) {
                removed.add(beforeItems.get(key));
            }
            var changed = new ArrayList<Map<String, Object>>();
            for (var key : commonKeys) {
                if (!Objects.equals(beforeItems.get(key), afterItems.get(key))) {
                    changed.add(
                        mapOf(
                            "before",
                            beforeItems.get(key),
                            "after",
                            afterItems.get(key)
                        )
                    );
                }
            }
            boolean drift = !added.isEmpty() || !removed.isEmpty() || !changed.isEmpty();
            anyDrift = anyDrift || drift;
            sections.put(
                section,
                mapOf(
                    "added",
                    added,
                    "removed",
                    removed,
                    "changed",
                    changed,
                    "drift",
                    drift
                )
            );
        }
        result.put("available", true);
        result.put("from_snapshot_id", previous.id());
        result.put("to_snapshot_id", target.id());
        result.put("sections", sections);
        result.put("drift", anyDrift);
        result.put("network_drift", anyDrift);
        return result;
    }

    public Map<String, Object> overview(List<String> machineIds) {
        var now = Timestamps.utcNow();
        var events = repository.listEvents(
            null,
            null,
            null,
            null,
            null,
            machineIds,
            null,
            null,
            100000,
            0
        );
        var byStatus = new LinkedHashMap<String, Object>();
        for (var status : List.of(
            "open",
            "acknowledged",
            "mitigated",
            "closed",
            "false_positive"
        )) {
            byStatus.put(status, 0);
        }
        var bySeverity = new LinkedHashMap<String, Object>();
        for (var severity : List.of(
            "critical",
            "high",
            "medium",
            "low",
            "info",
            "warning"
        )) {
            bySeverity.put(severity, 0);
        }
        int active = 0;
        int highRiskActive = 0;
        int activeCritical = 0;
        int activeHigh = 0;
        Instant latestOccurred = null;
        var sourceCounts = new LinkedHashMap<String, Long>();
        var typeCounts = new LinkedHashMap<String, Long>();
        var trendStart = now.atZone(ZoneOffset.UTC).toLocalDate().minusDays(6);
        var trendDates = new ArrayList<String>();
        for (int index = 0; index < 7; index++) {
            trendDates.add(trendStart.plusDays(index).toString());
        }
        var eventCountsByDay = new LinkedHashMap<String, Integer>();
        for (var day : trendDates) {
            eventCountsByDay.put(day, 0);
        }
        for (var event : events) {
            byStatus.merge(event.status(), 1, (left, right) ->
                ((Number) left).intValue() + ((Number) right).intValue()
            );
            bySeverity.merge(event.severity(), 1, (left, right) ->
                ((Number) left).intValue() + ((Number) right).intValue()
            );
            if (
                Set.of("open", "acknowledged", "mitigated").contains(event.status())
            ) {
                active++;
                if (
                    "critical".equals(event.severity())
                        || "high".equals(event.severity())
                ) {
                    highRiskActive++;
                }
                if ("critical".equals(event.severity())) {
                    activeCritical++;
                } else if ("high".equals(event.severity())) {
                    activeHigh++;
                }
            }
            if (latestOccurred == null || event.occurredAt().isAfter(latestOccurred)) {
                latestOccurred = event.occurredAt();
            }
            if (event.srcIp() != null && !event.srcIp().isEmpty()) {
                sourceCounts.merge(event.srcIp(), 1L, Long::sum);
            }
            typeCounts.merge(event.eventType(), 1L, Long::sum);
            var day = event.occurredAt().atZone(ZoneOffset.UTC).toLocalDate().toString();
            if (eventCountsByDay.containsKey(day)) {
                eventCountsByDay.merge(day, 1, Integer::sum);
            }
        }
        var eventTrend = new ArrayList<Map<String, Object>>();
        for (var day : trendDates) {
            eventTrend.add(mapOf("date", day, "count", eventCountsByDay.get(day)));
        }
        var blockRules = repository.listBlockRules();
        var blockCounts = new LinkedHashMap<String, Object>();
        for (var status : List.of("proposed", "active", "expired", "revoked")) {
            blockCounts.put(status, 0);
        }
        for (var rule : blockRules) {
            var effective = blockEffectiveStatus(rule, now);
            blockCounts.merge(effective, 1, (left, right) ->
                ((Number) left).intValue() + ((Number) right).intValue()
            );
        }
        var machines = scopedMachines(machineIds);
        var inventories = new LinkedHashMap<String, MachineInventoryRecord>();
        for (var machine : machines) {
            machineRepository
                .findInventory(machine.machineId())
                .ifPresent(inventory ->
                    inventories.put(machine.machineId(), inventory)
                );
        }
        var findingsBySeverity = new LinkedHashMap<String, Object>();
        for (var severity : List.of(
            "critical",
            "high",
            "medium",
            "low",
            "info",
            "warning"
        )) {
            findingsBySeverity.put(severity, 0);
        }
        var findingsByKind = new LinkedHashMap<String, Long>();
        int findingsTotal = 0;
        int highRiskFindings = 0;
        for (var machine : machines) {
            var inventory = inventories.get(machine.machineId());
            if (inventory == null) {
                continue;
            }
            var report = inventory.report() == null
                ? Map.<String, Object>of()
                : inventory.report();
            for (var finding : NetworkExposureAnalyzer.collectMachineFindings(
                machine.machineId(),
                report,
                inventory.receivedAt(),
                now
            )) {
                findingsTotal++;
                var severity = String.valueOf(finding.get("severity"));
                findingsBySeverity.merge(severity, 1, (left, right) ->
                    ((Number) left).intValue() + ((Number) right).intValue()
                );
                findingsByKind.merge(
                    String.valueOf(finding.get("kind")),
                    1L,
                    Long::sum
                );
                if ("critical".equals(severity) || "high".equals(severity)) {
                    highRiskFindings++;
                }
            }
        }
        var attackStats = listAttackStats(machineIds, null, 7, 1, 0);
        @SuppressWarnings("unchecked")
        var attackTotals = (Map<String, Object>) attackStats.get("totals");
        int attackWindowBlocked = ((Number) attackTotals.get("blocked")).intValue();
        String status;
        if (
            activeCritical > 0
                || ((Number) findingsBySeverity.get("critical")).intValue() > 0
        ) {
            status = "critical";
        } else if (activeHigh > 0 || highRiskFindings > 0) {
            status = "high";
        } else if (active > 0 || findingsTotal > 0) {
            status = "medium";
        } else {
            status = "normal";
        }
        if (
            "normal".equals(status)
                && (!events.isEmpty()
                    || !blockRules.isEmpty()
                    || attackWindowBlocked > 0)
        ) {
            status = "low";
        }
        var eventMap = new LinkedHashMap<String, Object>();
        eventMap.put("total", events.size());
        eventMap.put("active", active);
        eventMap.put("high_risk_active", highRiskActive);
        eventMap.put("active_critical", activeCritical);
        eventMap.put("active_high", activeHigh);
        eventMap.put("by_status", byStatus);
        eventMap.put("by_severity", bySeverity);
        eventMap.put(
            "latest_occurred_at",
            Timestamps.isoformatZ(latestOccurred)
        );
        eventMap.put("trend", eventTrend);
        eventMap.put(
            "top_sources",
            topLabelCounts(sourceCounts, 5)
        );
        eventMap.put(
            "top_event_types",
            topLabelCounts(typeCounts, 5)
        );
        var blocklistMap = new LinkedHashMap<String, Object>();
        blocklistMap.put("total", blockRules.size());
        blocklistMap.putAll(blockCounts);
        blocklistMap.put("enforcement", ENFORCEMENT_MODE);
        var exposureMap = new LinkedHashMap<String, Object>();
        exposureMap.put("machines_total", machines.size());
        exposureMap.put(
            "machines_with_inventory",
            machines.stream()
                .filter(machine -> inventories.containsKey(machine.machineId()))
                .count()
        );
        exposureMap.put("findings_total", findingsTotal);
        exposureMap.put("high_risk_findings", highRiskFindings);
        exposureMap.put("findings_by_severity", findingsBySeverity);
        var sortedKind = new LinkedHashMap<String, Object>();
        findingsByKind.keySet().stream().sorted().forEach(key ->
            sortedKind.put(key, findingsByKind.get(key))
        );
        exposureMap.put("findings_by_kind", sortedKind);
        @SuppressWarnings("unchecked")
        var today = (Map<String, Object>) attackStats.get("today");
        var todaySubset = new LinkedHashMap<String, Object>();
        for (var key : List.of(
            "date",
            "attempts",
            "blocked",
            "unique_sources",
            "unique_blocked_sources"
        )) {
            todaySubset.put(key, today.get(key));
        }
        var trend = new ArrayList<Map<String, Object>>();
        for (var item : (List<Map<String, Object>>) attackStats.get("daily")) {
            var entry = new LinkedHashMap<String, Object>();
            for (var key : List.of("date", "attempts", "blocked", "unique_sources")) {
                entry.put(key, item.get(key));
            }
            trend.add(entry);
        }
        var attacksMap = new LinkedHashMap<String, Object>();
        attacksMap.put("window_days", attackStats.get("window_days"));
        attacksMap.put("start_date", attackStats.get("start_date"));
        attacksMap.put("end_date", attackStats.get("end_date"));
        attacksMap.put("today", todaySubset);
        attacksMap.put(
            "window",
            mapOf(
                "attempts",
                attackTotals.get("attempts"),
                "blocked",
                attackTotals.get("blocked")
            )
        );
        attacksMap.put("trend", trend);
        attacksMap.put("top_sources", attackStats.get("top_sources"));
        attacksMap.put(
            "top_event_types",
            attackStats.get("top_event_types")
        );
        attacksMap.put(
            "machines_reporting",
            ((List<?>) attackStats.get("machines")).size()
        );
        var result = new LinkedHashMap<String, Object>();
        result.put("status", status);
        result.put(
            "scope",
            mapOf(
                "restricted",
                machineIds != null,
                "machine_ids",
                machineIds == null
                    ? null
                    : machineIds.stream().sorted().toList()
            )
        );
        result.put("events", eventMap);
        result.put("blocklist", blocklistMap);
        result.put("exposure", exposureMap);
        result.put("attacks", attacksMap);
        return result;
    }

    public Map<String, Object> listAttackStats(
        List<String> machineIds,
        String machineId,
        int days,
        int limit,
        int offset
    ) {
        var current = Timestamps.utcNow();
        int cappedDays = Math.max(1, Math.min(days, 31));
        var normalizedMachineId = machineId == null || machineId.isBlank()
            ? null
            : machineId;
        if (normalizedMachineId != null) {
            findMachine(normalizedMachineId);
            if (
                machineIds != null
                    && !machineIds.contains(normalizedMachineId)
            ) {
                throw new ApiError(
                    ErrorCode.FORBIDDEN,
                    "Machine is outside the user's machine scope",
                    Map.of("machine_id", normalizedMachineId)
                );
            }
        }
        var today = current.atZone(ZoneOffset.UTC).toLocalDate();
        var start = today.minusDays(cappedDays - 1);
        var end = today;
        var rows = repository.listAttackStats(
            machineIds,
            normalizedMachineId,
            start,
            end
        );
        var dates = new ArrayList<String>();
        var buckets = new LinkedHashMap<String, Bucket>();
        for (int index = 0; index < cappedDays; index++) {
            var day = start.plusDays(index).toString();
            dates.add(day);
            buckets.put(day, new Bucket());
        }
        var machineTotals = new LinkedHashMap<String, MachineTotals>();
        for (var row : rows) {
            var day = row.day().toString();
            var bucket = buckets.get(day);
            if (bucket == null) {
                continue;
            }
            bucket.attempts += row.attempts();
            bucket.blocked += row.blocked();
            var sourceIps = row.sourceIps();
            bucket.sources.addAll(sourceIps);
            if (row.uniqueSources() > sourceIps.size()) {
                bucket.truncated = true;
            }
            addCounter(bucket.byType, row.byType());
            addCounter(bucket.bySensor, row.bySensor());
            addCounter(bucket.byAction, row.byAction());
            for (var item : row.topSources()) {
                if (item.get("ip") != null && !String.valueOf(item.get("ip")).isEmpty()) {
                    long count = item.get("count") instanceof Number number
                        ? number.longValue()
                        : 0L;
                    bucket.topSources.merge(
                        String.valueOf(item.get("ip")),
                        count,
                        Long::sum
                    );
                }
            }
            var collectedAt = Timestamps.isoformatZ(row.collectedAt());
            if (
                bucket.collectedAt == null
                    || collectedAt.compareTo(bucket.collectedAt) > 0
            ) {
                bucket.collectedAt = collectedAt;
            }
            var machineEntry = machineTotals.computeIfAbsent(
                row.machineId(),
                id -> new MachineTotals(id)
            );
            machineEntry.attempts += row.attempts();
            machineEntry.blocked += row.blocked();
            machineEntry.sources.addAll(sourceIps);
            if (row.uniqueSources() > sourceIps.size()) {
                machineEntry.truncated = true;
            }
            if (
                machineEntry.lastCollectedAt == null
                    || collectedAt.compareTo(machineEntry.lastCollectedAt) > 0
            ) {
                machineEntry.lastCollectedAt = collectedAt;
                machineEntry.latestDay = day;
            }
        }
        var daily = new ArrayList<Map<String, Object>>();
        var totalTopSources = new LinkedHashMap<String, Long>();
        var totalTypes = new LinkedHashMap<String, Long>();
        int totalAttempts = 0;
        int totalBlocked = 0;
        for (var day : dates) {
            var bucket = buckets.get(day);
            int uniqueSources;
            if (bucket.truncated) {
                int sum = 0;
                for (var row : rows) {
                    if (row.day().toString().equals(day)) {
                        sum += row.uniqueSources();
                    }
                }
                uniqueSources = sum;
            } else {
                uniqueSources = bucket.sources.size();
            }
            int uniqueBlocked = bucket.blocked > 0 ? uniqueSources : 0;
            addAll(totalTopSources, bucket.topSources);
            addAll(totalTypes, bucket.byType);
            totalAttempts += bucket.attempts;
            totalBlocked += bucket.blocked;
            var topSources = new ArrayList<Map<String, Object>>();
            for (var entry : topEntries(bucket.topSources, 10)) {
                topSources.add(mapOf("ip", entry.getKey(), "count", entry.getValue()));
            }
            var dayMap = new LinkedHashMap<String, Object>();
            dayMap.put("date", day);
            dayMap.put("attempts", bucket.attempts);
            dayMap.put("blocked", bucket.blocked);
            dayMap.put("unique_sources", uniqueSources);
            dayMap.put("unique_blocked_sources", uniqueBlocked);
            dayMap.put("by_type", sortedStringMap(bucket.byType));
            dayMap.put("by_sensor", sortedStringMap(bucket.bySensor));
            dayMap.put("by_action", sortedStringMap(bucket.byAction));
            dayMap.put("top_sources", topSources);
            dayMap.put("collected_at", bucket.collectedAt);
            daily.add(dayMap);
        }
        var todayEntry = daily.get(daily.size() - 1);
        int cappedLimit = Math.max(1, Math.min(limit, 200));
        int cappedOffset = Math.max(0, offset);
        var items = rows.stream()
            .map(NetworkSecurityService::attackStatToMap)
            .toList();
        int from = Math.min(cappedOffset, items.size());
        int to = Math.min(from + cappedLimit, items.size());
        var page = List.copyOf(items.subList(from, to));
        var machines = new ArrayList<Map<String, Object>>();
        for (var machineIdValue : machineTotals.keySet().stream().sorted().toList()) {
            var entry = machineTotals.get(machineIdValue);
            int uniqueSources;
            if (entry.truncated) {
                int sum = 0;
                for (var row : rows) {
                    if (row.machineId().equals(machineIdValue)) {
                        sum += row.uniqueSources();
                    }
                }
                uniqueSources = sum;
            } else {
                uniqueSources = entry.sources.size();
            }
            var machineMap = new LinkedHashMap<String, Object>();
            machineMap.put("machine_id", machineIdValue);
            machineMap.put("attempts", entry.attempts);
            machineMap.put("blocked", entry.blocked);
            machineMap.put("unique_sources", uniqueSources);
            machineMap.put("last_collected_at", entry.lastCollectedAt);
            machineMap.put("latest_day", entry.latestDay);
            machines.add(machineMap);
        }
        var result = new LinkedHashMap<String, Object>();
        result.put("schema_version", 1);
        result.put("generated_at", Timestamps.isoformatZ(current));
        result.put(
            "scope",
            mapOf(
                "restricted",
                machineIds != null,
                "machine_ids",
                machineIds == null
                    ? null
                    : machineIds.stream().sorted().toList()
            )
        );
        result.put("machine_id", normalizedMachineId);
        result.put("window_days", cappedDays);
        result.put("start_date", start.toString());
        result.put("end_date", end.toString());
        result.put("daily", daily);
        result.put("today", todayEntry);
        result.put(
            "totals",
            mapOf(
                "attempts",
                totalAttempts,
                "blocked",
                totalBlocked,
                "days",
                cappedDays
            )
        );
        var topSources = new ArrayList<Map<String, Object>>();
        for (var entry : topEntries(totalTopSources, 5)) {
            topSources.add(mapOf("label", entry.getKey(), "count", entry.getValue()));
        }
        var topTypes = new ArrayList<Map<String, Object>>();
        for (var entry : topEntries(totalTypes, 5)) {
            topTypes.add(mapOf("label", entry.getKey(), "count", entry.getValue()));
        }
        result.put("top_sources", topSources);
        result.put("top_event_types", topTypes);
        result.put("machines", machines);
        result.put("items", page);
        result.put("total", items.size());
        result.put("limit", cappedLimit);
        result.put("offset", cappedOffset);
        return result;
    }

    public Map<String, Object> listEvents(
        String severity,
        String status,
        String sensor,
        String source,
        String machineId,
        List<String> machineIds,
        Instant fromTime,
        Instant toTime,
        int limit,
        int offset
    ) {
        int cappedLimit = Math.max(1, Math.min(limit, 200));
        int cappedOffset = Math.max(0, offset);
        var rows = repository.listEvents(
            severity,
            status,
            sensor,
            source,
            machineId,
            machineIds,
            fromTime,
            toTime,
            cappedLimit,
            cappedOffset
        );
        long total = repository.countEvents(
            severity,
            status,
            sensor,
            source,
            machineId,
            machineIds,
            fromTime,
            toTime
        );
        var items = rows.stream()
            .map(NetworkSecurityService::eventToMap)
            .toList();
        var result = new LinkedHashMap<String, Object>();
        result.put("items", items);
        result.put("events", items);
        result.put("total", total);
        result.put("limit", cappedLimit);
        result.put("offset", cappedOffset);
        return result;
    }

    // ------------------------------------------------------------------ helpers

    private record MachineInfo(String machineId) {}

    private MachineInfo findMachine(String machineId) {
        return machineRepository
            .findById(machineId)
            .map(machine -> new MachineInfo(machine.machineId()))
            .orElseThrow(() -> new ApiError(
                ErrorCode.MACHINE_NOT_FOUND,
                "Machine not found: " + machineId
            ));
    }

    private static final class Bucket {
        int attempts;
        int blocked;
        final Set<String> sources = new LinkedHashSet<>();
        boolean truncated;
        final Map<String, Long> byType = new LinkedHashMap<>();
        final Map<String, Long> bySensor = new LinkedHashMap<>();
        final Map<String, Long> byAction = new LinkedHashMap<>();
        final Map<String, Long> topSources = new LinkedHashMap<>();
        String collectedAt;
    }

    private static final class MachineTotals {
        final String machineId;
        int attempts;
        int blocked;
        final Set<String> sources = new LinkedHashSet<>();
        boolean truncated;
        String lastCollectedAt;
        String latestDay;

        MachineTotals(String machineId) {
            this.machineId = machineId;
        }
    }

    private static void addCounter(
        Map<String, Long> target,
        Map<String, Object> source
    ) {
        if (source == null) {
            return;
        }
        for (var entry : source.entrySet()) {
            if (entry.getValue() instanceof Number number) {
                target.merge(entry.getKey(), number.longValue(), Long::sum);
            }
        }
    }

    private static void addAll(
        Map<String, Long> target,
        Map<String, Long> source
    ) {
        for (var entry : source.entrySet()) {
            target.merge(entry.getKey(), entry.getValue(), Long::sum);
        }
    }

    private static List<Map.Entry<String, Long>> topEntries(
        Map<String, Long> counts,
        int max
    ) {
        return counts.entrySet()
            .stream()
            .sorted(Map.Entry.<String, Long>comparingByValue().reversed())
            .limit(max)
            .toList();
    }

    private static Map<String, Object> sortedStringMap(Map<String, Long> counts) {
        var sorted = new LinkedHashMap<String, Object>();
        counts.keySet().stream().sorted().forEach(key ->
            sorted.put(key, counts.get(key))
        );
        return sorted;
    }

    private static Map<String, Object> attackStatToMap(
        NetworkAttackDailyStatRecord row
    ) {
        var map = new LinkedHashMap<String, Object>();
        map.put("stat_id", row.id());
        map.put("machine_id", row.machineId());
        map.put("day", row.day().toString());
        map.put("attempts", row.attempts());
        map.put("blocked", row.blocked());
        map.put("unique_sources", row.uniqueSources());
        map.put("unique_blocked_sources", row.uniqueBlockedSources());
        map.put("top_sources", row.topSources());
        map.put("source_ips", row.sourceIps());
        map.put("by_type", row.byType());
        map.put("by_sensor", row.bySensor());
        map.put("by_action", row.byAction());
        map.put("source", row.source());
        map.put("collected_by", row.collectedBy());
        map.put("collected_at", Timestamps.isoformatZ(row.collectedAt()));
        map.put("updated_at", Timestamps.isoformatZ(row.updatedAt()));
        return map;
    }

    public static Map<String, Object> eventToMap(
        NetworkSecurityEventRecord event
    ) {
        var map = new LinkedHashMap<String, Object>();
        map.put("event_id", event.eventId());
        map.put("external_id", event.externalId());
        map.put("fingerprint", event.fingerprint());
        map.put("source", event.source());
        map.put("sensor", event.sensor());
        map.put("event_type", event.eventType());
        map.put("severity", event.severity());
        map.put("status", event.status());
        map.put("action", event.action());
        map.put("src_ip", event.srcIp());
        map.put("dst_ip", event.dstIp());
        map.put("dst_port", event.dstPort());
        map.put("protocol", event.protocol());
        map.put("rule_id", event.ruleId());
        map.put("machine_id", event.machineId());
        map.put("target", event.target());
        map.put("details", event.details() == null ? Map.of() : event.details());
        map.put("occurred_at", Timestamps.isoformatZ(event.occurredAt()));
        map.put("first_seen_at", Timestamps.isoformatZ(event.firstSeenAt()));
        map.put("last_seen_at", Timestamps.isoformatZ(event.lastSeenAt()));
        map.put("occurrences", event.occurrences());
        map.put("incident_id", event.incidentId());
        map.put("status_note", event.statusNote());
        map.put("created_by", event.createdBy());
        map.put("acknowledged_by", event.acknowledgedBy());
        map.put("acknowledged_at", Timestamps.isoformatZ(event.acknowledgedAt()));
        map.put("closed_at", Timestamps.isoformatZ(event.closedAt()));
        map.put("created_at", Timestamps.isoformatZ(event.createdAt()));
        map.put("updated_at", Timestamps.isoformatZ(event.updatedAt()));
        return map;
    }

    private static int severityRank(String severity) {
        return SEVERITY_RANK.getOrDefault(
            severity == null ? "" : severity.toLowerCase(),
            0
        );
    }

    private MachineRecord findMachineFull(String machineId) {
        return machineRepository
            .findById(machineId)
            .orElseThrow(() -> new ApiError(
                ErrorCode.MACHINE_NOT_FOUND,
                "Machine not found: " + machineId
            ));
    }

    private List<MachineRecord> scopedMachines(List<String> machineIds) {
        return machineRepository.listAll().stream()
            .filter(machine ->
                machineIds == null || machineIds.contains(machine.machineId())
            )
            .toList();
    }

    private static Map<String, Object> canonicalCatalogMap(
        String section,
        List<Object> items
    ) {
        var map = new LinkedHashMap<String, Object>();
        for (var item : items) {
            map.put(
                NetworkExposureAnalyzer.canonicalSectionItem(section, item),
                item
            );
        }
        return map;
    }

    private static List<String> difference(
        Set<String> left,
        Set<String> right
    ) {
        var result = new ArrayList<String>();
        for (var item : left) {
            if (!right.contains(item)) {
                result.add(item);
            }
        }
        return result;
    }

    private static List<String> intersection(
        Set<String> left,
        Set<String> right
    ) {
        var result = new ArrayList<String>();
        for (var item : left) {
            if (right.contains(item)) {
                result.add(item);
            }
        }
        return result;
    }

    private static List<Map<String, Object>> topLabelCounts(
        Map<String, Long> counts,
        int max
    ) {
        var result = new ArrayList<Map<String, Object>>();
        for (var entry : counts.entrySet()
            .stream()
            .sorted(Map.Entry.<String, Long>comparingByValue().reversed())
            .limit(max)
            .toList()) {
            result.add(mapOf("label", entry.getKey(), "count", entry.getValue()));
        }
        return result;
    }

    private NetworkSecurityEventRecord findEvent(String eventId) {
        return repository
            .findEventByEventId(eventId)
            .orElseThrow(() -> new ApiError(
                ErrorCode.NOT_FOUND,
                "Network security event not found: " + eventId
            ));
    }

    private static String manualEventFingerprint(
        NetworkSecurityEventCreate data,
        Instant occurredAt
    ) {
        Map<String, Object> material;
        if (data.externalId() != null && !data.externalId().isEmpty()) {
            material = mapOf(
                "sensor",
                data.sensor(),
                "external_id",
                data.externalId()
            );
        } else {
            material = mapOf(
                "sensor",
                data.sensor(),
                "event_type",
                data.eventType(),
                "src_ip",
                data.srcIp(),
                "dst_ip",
                data.dstIp(),
                "dst_port",
                data.dstPort(),
                "protocol",
                data.protocol(),
                "occurred_at",
                Timestamps.isoformatZ(occurredAt)
            );
        }
        var canonical = ApprovalParamsHash.canonicalJson(material);
        try {
            var digest = MessageDigest.getInstance("SHA-256")
                .digest(canonical.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is not available", exception);
        }
    }

    private NetworkBlockRuleRecord findBlockRule(String ruleId) {
        return repository
            .findBlockRule(ruleId)
            .orElseThrow(() -> new ApiError(
                ErrorCode.NOT_FOUND,
                "Network block rule not found: " + ruleId
            ));
    }

    private record CanonicalIndicator(String indicator, String type) {}

    private static CanonicalIndicator canonicalIndicator(String value) {
        var text = value == null ? "" : value.strip();
        try {
            if (text.contains("/")) {
                var canonical = IpAddresses.normalizeCidr(text);
                int prefix = Integer.parseInt(
                    canonical.substring(canonical.indexOf('/') + 1)
                );
                int minPrefix = canonical.contains(":") ? 16 : 8;
                if (prefix < minPrefix) {
                    throw new ApiError(
                        ErrorCode.VALIDATION_ERROR,
                        "CIDR prefix is too broad; minimum /" + minPrefix
                            + " is allowed"
                    );
                }
                if (canonical.length() > 64) {
                    throw new ApiError(
                        ErrorCode.VALIDATION_ERROR,
                        "indicator is too long"
                    );
                }
                return new CanonicalIndicator(canonical, "cidr");
            }
            var canonical = IpAddresses.normalizeAddress(text);
            if (canonical.length() > 64) {
                throw new ApiError(
                    ErrorCode.VALIDATION_ERROR,
                    "indicator is too long"
                );
            }
            return new CanonicalIndicator(canonical, "ip");
        } catch (IllegalArgumentException exception) {
            throw new ApiError(
                ErrorCode.VALIDATION_ERROR,
                "indicator must be a valid IPv4/IPv6 address or CIDR"
            );
        }
    }

    private static String blockEffectiveStatus(
        NetworkBlockRuleRecord rule,
        Instant now
    ) {
        if (
            ("proposed".equals(rule.status()) || "active".equals(rule.status()))
                && rule.expiresAt() != null
                && !rule.expiresAt().isAfter(now)
        ) {
            return "expired";
        }
        return rule.status();
    }

    private static Map<String, Object> blockRuleToMap(
        NetworkBlockRuleRecord rule,
        Instant now
    ) {
        var effective = blockEffectiveStatus(rule, now);
        var map = new LinkedHashMap<String, Object>();
        map.put("rule_id", rule.ruleId());
        map.put("indicator", rule.indicator());
        map.put("indicator_type", rule.indicatorType());
        map.put("reason", rule.reason());
        map.put("source_event_id", rule.sourceEventId());
        map.put("status", rule.status());
        map.put("effective_status", effective);
        map.put("expired", "expired".equals(effective));
        map.put("created_by", rule.createdBy());
        map.put("approved_by", rule.approvedBy());
        map.put("created_at", Timestamps.isoformatZ(rule.createdAt()));
        map.put("approved_at", Timestamps.isoformatZ(rule.approvedAt()));
        map.put("expires_at", Timestamps.isoformatZ(rule.expiresAt()));
        map.put("revoked_by", rule.revokedBy());
        map.put("revoked_at", Timestamps.isoformatZ(rule.revokedAt()));
        map.put("updated_at", Timestamps.isoformatZ(rule.updatedAt()));
        map.put("enforcement", ENFORCEMENT_MODE);
        map.put("enforcement_note", ENFORCEMENT_NOTE);
        return map;
    }
    private static String fingerprintOf(String sensor, String externalId) {
        var canonical = ApprovalParamsHash.canonicalJson(
            mapOf("external_id", externalId, "sensor", sensor)
        );
        try {
            var digest = MessageDigest.getInstance("SHA-256")
                .digest(canonical.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is not available", exception);
        }
    }

    private static Map<String, Object> redactMap(
        Map<String, Object> base,
        Map<String, Object> extra
    ) {
        var combined = new LinkedHashMap<String, Object>();
        if (extra != null) {
            combined.putAll(extra);
        }
        combined.putAll(base);
        var redacted = Redactor.redactData(combined, 512, 8, 100);
        if (redacted instanceof Map<?, ?> map) {
            var result = new LinkedHashMap<String, Object>();
            map.forEach((key, value) -> result.put(String.valueOf(key), value));
            return result;
        }
        return Map.of();
    }

    private static Map<String, Object> mapIntInt(
        Map<String, Integer> value
    ) {
        var result = new LinkedHashMap<String, Object>();
        if (value != null) {
            value.forEach((key, item) -> result.put(key, item));
        }
        return result;
    }

    private static String randomHex(int bytes) {
        var buffer = new byte[bytes];
        RANDOM.nextBytes(buffer);
        return HexFormat.of().formatHex(buffer);
    }

    private static Map<String, Object> mapOf(Object... pairs) {
        var map = new LinkedHashMap<String, Object>();
        for (int index = 0; index < pairs.length; index += 2) {
            map.put(String.valueOf(pairs[index]), pairs[index + 1]);
        }
        return map;
    }
}
