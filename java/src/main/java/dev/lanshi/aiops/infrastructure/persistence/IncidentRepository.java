package dev.lanshi.aiops.infrastructure.persistence;

import dev.lanshi.aiops.domain.time.Timestamps;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import java.sql.PreparedStatement;
import java.sql.Statement;
import java.sql.Types;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.stereotype.Repository;
import tools.jackson.databind.cfg.DateTimeFeature;
import tools.jackson.databind.json.JsonMapper;

/**
 * JDBC repository for incidents, timeline events, approvals, idempotency
 * records, maintenance windows and the transactional outbox.
 */
@Repository
public final class IncidentRepository {

    private static final JsonCodec STATIC_JSON = new JsonCodec(
        JsonMapper.builder()
            .disable(DateTimeFeature.WRITE_DATES_AS_TIMESTAMPS)
            .build()
    );

    private static final String INCIDENT_COLUMNS =
        "id, incident_id, source, fingerprint, service, target, severity, status, "
            + "alert, triage_guidance, ai_diagnosis, resolution, occurred_at, "
            + "created_at, updated_at, closed_at, dedup_count, machine_id, "
            + "dsh_pi_permission_mode";

    private static final RowMapper<IncidentRecord> INCIDENT_MAPPER =
        (result, rowNum) ->
            new IncidentRecord(
                result.getLong("id"),
                result.getString("incident_id"),
                result.getString("source"),
                result.getString("fingerprint"),
                result.getString("service"),
                result.getString("target"),
                result.getString("severity"),
                result.getString("status"),
                readMap(result.getString("alert")),
                readMap(result.getString("triage_guidance")),
                readMap(result.getString("ai_diagnosis")),
                readMap(result.getString("resolution")),
                parseInstant(result.getString("occurred_at")),
                parseInstant(result.getString("created_at")),
                parseInstant(result.getString("updated_at")),
                parseInstant(result.getString("closed_at")),
                result.getInt("dedup_count"),
                result.getString("machine_id"),
                result.getString("dsh_pi_permission_mode")
            );

    private final JdbcTemplate jdbc;
    private final JsonCodec json;

    private static final String CALLBACK_DELIVERY_COLUMNS =
        "id, action_id, decision, incident_id, request_hash, result_json, "
            + "created_at, processed_at";

    private static final RowMapper<CallbackDeliveryRecord> CALLBACK_DELIVERY_MAPPER =
        (result, rowNum) ->
            new CallbackDeliveryRecord(
                result.getLong("id"),
                result.getString("action_id"),
                result.getString("decision"),
                result.getString("incident_id"),
                result.getString("request_hash"),
                readMap(result.getString("result_json")),
                parseInstant(result.getString("created_at")),
                parseInstant(result.getString("processed_at"))
            );

    private static final RowMapper<FeishuMessageReceiptRecord> FEISHU_RECEIPT_MAPPER =
        (result, rowNum) ->
            new FeishuMessageReceiptRecord(
                result.getString("message_id"),
                result.getString("event_id"),
                result.getString("chat_id"),
                result.getString("sender_open_id"),
                result.getString("incident_id"),
                parseInstant(result.getString("created_at"))
            );

    private static final String MAINTENANCE_WINDOW_COLUMNS =
        "id, window_id, name, machine_id, service, alert_name, starts_at, "
            + "ends_at, reason, active, created_by, created_at";

    private static final RowMapper<MaintenanceWindowRecord> MAINTENANCE_WINDOW_MAPPER =
        (result, rowNum) ->
            new MaintenanceWindowRecord(
                result.getLong("id"),
                result.getString("window_id"),
                result.getString("name"),
                result.getString("machine_id"),
                result.getString("service"),
                result.getString("alert_name"),
                parseInstant(result.getString("starts_at")),
                parseInstant(result.getString("ends_at")),
                result.getString("reason"),
                result.getBoolean("active"),
                result.getString("created_by"),
                parseInstant(result.getString("created_at"))
            );

    private static final String CHANGE_RECORD_COLUMNS =
        "id, change_id, source, machine_id, service, summary, details, "
            + "external_id, changed_at, created_by, created_at";

    private static final RowMapper<ChangeRecordRecord> CHANGE_RECORD_MAPPER =
        (result, rowNum) ->
            new ChangeRecordRecord(
                result.getLong("id"),
                result.getString("change_id"),
                result.getString("source"),
                result.getString("machine_id"),
                result.getString("service"),
                result.getString("summary"),
                readMap(result.getString("details")),
                result.getString("external_id"),
                parseInstant(result.getString("changed_at")),
                result.getString("created_by"),
                parseInstant(result.getString("created_at"))
            );

    private static final String KNOWLEDGE_ENTRY_COLUMNS =
        "id, entry_id, kind, title, service, alert_name, action, summary, "
            + "content, status, source_incident_id, created_by, approved_by, "
            + "created_at, updated_at";

    private static final RowMapper<KnowledgeEntryRecord> KNOWLEDGE_ENTRY_MAPPER =
        (result, rowNum) ->
            new KnowledgeEntryRecord(
                result.getLong("id"),
                result.getString("entry_id"),
                result.getString("kind"),
                result.getString("title"),
                result.getString("service"),
                result.getString("alert_name"),
                result.getString("action"),
                result.getString("summary"),
                readMap(result.getString("content")),
                result.getString("status"),
                result.getString("source_incident_id"),
                result.getString("created_by"),
                result.getString("approved_by"),
                parseInstant(result.getString("created_at")),
                parseInstant(result.getString("updated_at"))
            );

    public IncidentRepository(Database database, JsonCodec json) {
        this.jdbc = database.jdbc();
        this.json = json;
    }

    public Optional<IncidentRecord> findIncidentById(String incidentId) {
        return jdbc
            .query(
                "SELECT " + INCIDENT_COLUMNS
                    + " FROM incidents WHERE incident_id = ?",
                INCIDENT_MAPPER,
                incidentId
            )
            .stream()
            .findFirst();
    }

    public Optional<IncidentRecord> findIncidentByNumericId(long id) {
        return jdbc
            .query(
                "SELECT " + INCIDENT_COLUMNS
                    + " FROM incidents WHERE id = ?",
                INCIDENT_MAPPER,
                id
            )
            .stream()
            .findFirst();
    }

    public Optional<IncidentRecord> findActiveIncident(
        String source,
        String fingerprint
    ) {
        var placeholders = String.join(
            ", ",
            ACTIVE_STATUSES.stream().map(status -> "?").toList()
        );
        var args = new ArrayList<Object>();
        args.add(source);
        args.add(fingerprint);
        args.addAll(ACTIVE_STATUSES);
        return jdbc
            .query(
                "SELECT " + INCIDENT_COLUMNS
                    + " FROM incidents WHERE source = ? AND fingerprint = ? "
                    + "AND status IN (" + placeholders + ")",
                INCIDENT_MAPPER,
                args.toArray()
            )
            .stream()
            .findFirst();
    }

    public Optional<IncidentRecord> findLatestBySourceFingerprintStatus(
        String source,
        String fingerprint,
        String status
    ) {
        return jdbc
            .query(
                "SELECT " + INCIDENT_COLUMNS
                    + " FROM incidents WHERE source = ? AND fingerprint = ? "
                    + "AND status = ? ORDER BY created_at DESC LIMIT 1",
                INCIDENT_MAPPER,
                source,
                fingerprint,
                status
            )
            .stream()
            .findFirst();
    }

    public Optional<IncidentRecord> findSuppressedWithin(
        String source,
        String fingerprint,
        Instant startsAt,
        Instant endsAt
    ) {
        return jdbc
            .query(
                "SELECT " + INCIDENT_COLUMNS
                    + " FROM incidents WHERE source = ? AND fingerprint = ? "
                    + "AND status = ? AND created_at >= ? AND created_at <= ? "
                    + "ORDER BY created_at DESC LIMIT 1",
                INCIDENT_MAPPER,
                source,
                fingerprint,
                "SUPPRESSED",
                formatInstant(startsAt),
                formatInstant(endsAt)
            )
            .stream()
            .findFirst();
    }

    public Optional<IncidentRecord> findLatestActive(
        String source,
        String fingerprint
    ) {
        var placeholders = String.join(
            ", ",
            ACTIVE_STATUSES.stream().map(status -> "?").toList()
        );
        var args = new ArrayList<Object>();
        args.add(source);
        args.add(fingerprint);
        args.addAll(ACTIVE_STATUSES);
        return jdbc
            .query(
                "SELECT " + INCIDENT_COLUMNS
                    + " FROM incidents WHERE source = ? AND fingerprint = ? "
                    + "AND status IN (" + placeholders + ") "
                    + "ORDER BY created_at DESC LIMIT 1",
                INCIDENT_MAPPER,
                args.toArray()
            )
            .stream()
            .findFirst();
    }

    public void cancelActiveJobsForIncident(
        String incidentId,
        String reason,
        Instant now
    ) {
        jdbc.update(
            "UPDATE jobs SET status = ?, error = ?, lease_token_hash = NULL, "
                + "lease_expires_at = NULL, finished_at = ?, updated_at = ? "
                + "WHERE incident_id = ? AND status IN (?, ?, ?)",
            "CANCELED",
            json.write(Map.of("reason", reason)),
            formatInstant(now),
            formatInstant(now),
            incidentId,
            "QUEUED",
            "CLAIMED",
            "RUNNING"
        );
    }

    public long insertIncident(IncidentRecord incident) {
        var sql =
            "INSERT INTO incidents (incident_id, source, fingerprint, service, "
                + "target, severity, status, alert, triage_guidance, ai_diagnosis, "
                + "resolution, occurred_at, created_at, updated_at, closed_at, "
                + "dedup_count, machine_id, dsh_pi_permission_mode) "
                + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
        return insertAndReturnId(sql, statement -> {
            statement.setString(1, incident.incidentId());
            statement.setString(2, incident.source());
            statement.setString(3, incident.fingerprint());
            statement.setString(4, incident.service());
            statement.setString(5, incident.target());
            statement.setString(6, incident.severity());
            statement.setString(7, incident.status());
            statement.setString(8, json.write(incident.alert()));
            setNullableJson(statement, 9, incident.triageGuidance());
            setNullableJson(statement, 10, incident.aiDiagnosis());
            setNullableJson(statement, 11, incident.resolution());
            statement.setString(12, formatInstant(incident.occurredAt()));
            statement.setString(13, formatInstant(incident.createdAt()));
            statement.setString(14, formatInstant(incident.updatedAt()));
            statement.setString(
                15,
                incident.closedAt() == null
                    ? null
                    : formatInstant(incident.closedAt())
            );
            statement.setInt(16, incident.dedupCount());
            statement.setString(17, incident.machineId());
            statement.setString(18, incident.dshPiPermissionMode());
        });
    }

    public void updateIncident(IncidentRecord incident) {
        jdbc.update(
            "UPDATE incidents SET source = ?, fingerprint = ?, service = ?, "
                + "target = ?, severity = ?, status = ?, alert = ?, "
                + "triage_guidance = ?, ai_diagnosis = ?, resolution = ?, "
                + "occurred_at = ?, updated_at = ?, closed_at = ?, "
                + "dedup_count = ?, machine_id = ?, dsh_pi_permission_mode = ? "
                + "WHERE id = ?",
            incident.source(),
            incident.fingerprint(),
            incident.service(),
            incident.target(),
            incident.severity(),
            incident.status(),
            json.write(incident.alert()),
            json.writeOrNull(incident.triageGuidance()),
            json.writeOrNull(incident.aiDiagnosis()),
            json.writeOrNull(incident.resolution()),
            formatInstant(incident.occurredAt()),
            formatInstant(incident.updatedAt()),
            incident.closedAt() == null
                ? null
                : formatInstant(incident.closedAt()),
            incident.dedupCount(),
            incident.machineId(),
            incident.dshPiPermissionMode(),
            incident.id()
        );
    }

    public void incrementDedup(long incidentId, Instant now) {
        jdbc.update(
            "UPDATE incidents SET dedup_count = dedup_count + 1, updated_at = ? "
                + "WHERE id = ?",
            formatInstant(now),
            incidentId
        );
    }

    public List<IncidentRecord> listIncidents(
        String service,
        String severity,
        String status,
        String fingerprint,
        String source,
        String machineId,
        List<String> machineIds,
        Instant fromTime,
        Instant toTime,
        int limit,
        int offset
    ) {
        var conditions = new ArrayList<String>();
        var args = new ArrayList<Object>();
        if (service != null) {
            conditions.add("service = ?");
            args.add(service);
        }
        if (severity != null) {
            conditions.add("severity = ?");
            args.add(severity.toLowerCase());
        }
        if (status != null) {
            conditions.add("status = ?");
            args.add(status.toUpperCase());
        }
        if (fingerprint != null) {
            conditions.add("fingerprint = ?");
            args.add(fingerprint);
        }
        if (source != null) {
            conditions.add("source = ?");
            args.add(source.toLowerCase());
        }
        if (machineId != null) {
            conditions.add("machine_id = ?");
            args.add(machineId);
        }
        if (machineIds != null) {
            if (machineIds.isEmpty()) {
                conditions.add("1 = 0");
            } else {
                conditions.add(
                    "machine_id IN ("
                        + String.join(", ", machineIds.stream().map(id -> "?").toList())
                        + ")"
                );
                args.addAll(machineIds);
            }
        }
        if (fromTime != null) {
            conditions.add("created_at >= ?");
            args.add(formatInstant(fromTime));
        }
        if (toTime != null) {
            conditions.add("created_at <= ?");
            args.add(formatInstant(toTime));
        }
        var where = conditions.isEmpty()
            ? ""
            : " WHERE " + String.join(" AND ", conditions);
        args.add(limit);
        args.add(offset);
        return jdbc.query(
            "SELECT " + INCIDENT_COLUMNS
                + " FROM incidents" + where
                + " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
            INCIDENT_MAPPER,
            args.toArray()
        );
    }

    public long countIncidents(
        String service,
        String severity,
        String status,
        String fingerprint,
        String source,
        String machineId,
        List<String> machineIds,
        Instant fromTime,
        Instant toTime
    ) {
        var conditions = new ArrayList<String>();
        var args = new ArrayList<Object>();
        if (service != null) {
            conditions.add("service = ?");
            args.add(service);
        }
        if (severity != null) {
            conditions.add("severity = ?");
            args.add(severity.toLowerCase());
        }
        if (status != null) {
            conditions.add("status = ?");
            args.add(status.toUpperCase());
        }
        if (fingerprint != null) {
            conditions.add("fingerprint = ?");
            args.add(fingerprint);
        }
        if (source != null) {
            conditions.add("source = ?");
            args.add(source.toLowerCase());
        }
        if (machineId != null) {
            conditions.add("machine_id = ?");
            args.add(machineId);
        }
        if (machineIds != null) {
            if (machineIds.isEmpty()) {
                conditions.add("1 = 0");
            } else {
                conditions.add(
                    "machine_id IN ("
                        + String.join(", ", machineIds.stream().map(id -> "?").toList())
                        + ")"
                );
                args.addAll(machineIds);
            }
        }
        if (fromTime != null) {
            conditions.add("created_at >= ?");
            args.add(formatInstant(fromTime));
        }
        if (toTime != null) {
            conditions.add("created_at <= ?");
            args.add(formatInstant(toTime));
        }
        var where = conditions.isEmpty()
            ? ""
            : " WHERE " + String.join(" AND ", conditions);
        Long count = jdbc.queryForObject(
            "SELECT COUNT(*) FROM incidents" + where,
            Long.class,
            args.toArray()
        );
        return count == null ? 0 : count;
    }

    public long insertEvent(IncidentEventRecord event) {
        var sql =
            "INSERT INTO incident_events (incident_id, event_type, stage, "
                + "input, output, operator, request_id, created_at) "
                + "VALUES (?, ?, ?, ?, ?, ?, ?, ?)";
        return insertAndReturnId(sql, statement -> {
            statement.setString(1, event.incidentId());
            statement.setString(2, event.eventType());
            statement.setString(3, event.stage());
            setNullableJsonValue(statement, 4, event.input());
            setNullableJsonValue(statement, 5, event.output());
            statement.setString(6, event.operator());
            statement.setString(7, event.requestId());
            statement.setString(8, formatInstant(event.createdAt()));
        });
    }

    public List<IncidentEventRecord> listEvents(String incidentId) {
        return jdbc.query(
            "SELECT id, incident_id, event_type, stage, input, output, operator, "
                + "request_id, created_at FROM incident_events "
                + "WHERE incident_id = ? ORDER BY created_at ASC, id ASC",
            EVENT_MAPPER,
            incidentId
        );
    }

    public List<IncidentEventRecord> listAuditEvents(
        String incidentId,
        String operator,
        String eventType,
        String stage,
        String machineId,
        List<String> machineIds,
        Instant fromTime,
        Instant toTime,
        int limit,
        int offset
    ) {
        var filters = auditFilters(
            incidentId,
            operator,
            eventType,
            stage,
            machineId,
            machineIds,
            fromTime,
            toTime
        );
        var args = filters.args();
        args.add(limit);
        args.add(offset);
        return jdbc.query(
            "SELECT id, incident_id, event_type, stage, input, output, operator, "
                + "request_id, created_at FROM incident_events"
                + filters.where()
                + " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
            EVENT_MAPPER,
            args.toArray()
        );
    }

    public long countAuditEvents(
        String incidentId,
        String operator,
        String eventType,
        String stage,
        String machineId,
        List<String> machineIds,
        Instant fromTime,
        Instant toTime
    ) {
        var filters = auditFilters(
            incidentId,
            operator,
            eventType,
            stage,
            machineId,
            machineIds,
            fromTime,
            toTime
        );
        Long count = jdbc.queryForObject(
            "SELECT COUNT(*) FROM incident_events" + filters.where(),
            Long.class,
            filters.args().toArray()
        );
        return count == null ? 0 : count;
    }

    private record AuditFilters(String where, List<Object> args) {}

    private static AuditFilters auditFilters(
        String incidentId,
        String operator,
        String eventType,
        String stage,
        String machineId,
        List<String> machineIds,
        Instant fromTime,
        Instant toTime
    ) {
        var conditions = new ArrayList<String>();
        var args = new ArrayList<Object>();
        if (incidentId != null && !incidentId.isEmpty()) {
            conditions.add("incident_id = ?");
            args.add(incidentId);
        }
        if (operator != null && !operator.isEmpty()) {
            conditions.add("operator = ?");
            args.add(operator);
        }
        if (eventType != null && !eventType.isEmpty()) {
            conditions.add("event_type = ?");
            args.add(eventType);
        }
        if (stage != null && !stage.isEmpty()) {
            conditions.add("stage = ?");
            args.add(stage);
        }
        if (machineId != null && !machineId.isEmpty()) {
            conditions.add(
                "incident_id IN (SELECT incident_id FROM incidents "
                    + "WHERE machine_id = ?)"
            );
            args.add(machineId);
        }
        if (machineIds != null) {
            if (machineIds.isEmpty()) {
                conditions.add("1 = 0");
            } else {
                conditions.add(
                    "incident_id IN (SELECT incident_id FROM incidents "
                        + "WHERE machine_id IN ("
                        + String.join(", ", machineIds.stream().map(item -> "?").toList())
                        + "))"
                );
                args.addAll(machineIds);
            }
        }
        if (fromTime != null) {
            conditions.add("created_at >= ?");
            args.add(formatInstant(fromTime));
        }
        if (toTime != null) {
            conditions.add("created_at <= ?");
            args.add(formatInstant(toTime));
        }
        var where = conditions.isEmpty()
            ? ""
            : " WHERE " + String.join(" AND ", conditions);
        return new AuditFilters(where, args);
    }

    public Optional<IncidentApprovalRecord> findApprovalById(String approvalId) {
        return jdbc
            .query(
                "SELECT " + APPROVAL_COLUMNS
                    + " FROM incident_approvals WHERE approval_id = ?",
                APPROVAL_MAPPER,
                approvalId
            )
            .stream()
            .findFirst();
    }

    public Optional<IncidentApprovalRecord> findApprovalByNotificationActionId(
        String actionId
    ) {
        return jdbc
            .query(
                "SELECT " + APPROVAL_COLUMNS
                    + " FROM incident_approvals "
                    + "WHERE notification_action_id = ? OR approval_id = ?",
                APPROVAL_MAPPER,
                actionId,
                actionId
            )
            .stream()
            .findFirst();
    }

    public List<IncidentApprovalRecord> listApprovals(String incidentId) {
        return jdbc.query(
            "SELECT " + APPROVAL_COLUMNS
                + " FROM incident_approvals WHERE incident_id = ? "
                + "ORDER BY created_at ASC, id ASC",
            APPROVAL_MAPPER,
            incidentId
        );
    }

    public long insertApproval(IncidentApprovalRecord approval) {
        var sql =
            "INSERT INTO incident_approvals (approval_id, incident_id, "
                + "action_kind, approved_action, approved_params_hash, "
                + "approved_params, approved_by, decision, expires_at, "
                + "created_at, decided_at, reason, notification_action_id, "
                + "reminded_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
        return insertAndReturnId(sql, statement -> {
            statement.setString(1, approval.approvalId());
            statement.setString(2, approval.incidentId());
            statement.setString(3, approval.actionKind());
            statement.setString(4, approval.approvedAction());
            statement.setString(5, approval.approvedParamsHash());
            setNullableJson(statement, 6, approval.approvedParams());
            statement.setString(7, approval.approvedBy());
            statement.setString(8, approval.decision());
            statement.setString(9, formatInstant(approval.expiresAt()));
            statement.setString(10, formatInstant(approval.createdAt()));
            statement.setString(
                11,
                approval.decidedAt() == null
                    ? null
                    : formatInstant(approval.decidedAt())
            );
            statement.setString(12, approval.reason());
            statement.setString(13, approval.notificationActionId());
            statement.setString(
                14,
                approval.remindedAt() == null
                    ? null
                    : formatInstant(approval.remindedAt())
            );
        });
    }

    public void updateApproval(IncidentApprovalRecord approval) {
        jdbc.update(
            "UPDATE incident_approvals SET action_kind = ?, "
                + "approved_action = ?, approved_params_hash = ?, "
                + "approved_params = ?, approved_by = ?, decision = ?, "
                + "expires_at = ?, decided_at = ?, reason = ?, "
                + "notification_action_id = ?, reminded_at = ? WHERE id = ?",
            approval.actionKind(),
            approval.approvedAction(),
            approval.approvedParamsHash(),
            json.writeOrNull(approval.approvedParams()),
            approval.approvedBy(),
            approval.decision(),
            formatInstant(approval.expiresAt()),
            approval.decidedAt() == null
                ? null
                : formatInstant(approval.decidedAt()),
            approval.reason(),
            approval.notificationActionId(),
            approval.remindedAt() == null
                ? null
                : formatInstant(approval.remindedAt()),
            approval.id()
        );
    }

    public List<CallbackDeliveryRecord> listCallbackDeliveriesByActionId(
        String actionId
    ) {
        return jdbc.query(
            "SELECT " + CALLBACK_DELIVERY_COLUMNS
                + " FROM callback_deliveries WHERE action_id = ? "
                + "ORDER BY id ASC",
            CALLBACK_DELIVERY_MAPPER,
            actionId
        );
    }

    public long insertCallbackDelivery(
        CallbackDeliveryRecord record
    ) {
        var sql =
            "INSERT INTO callback_deliveries (action_id, decision, "
                + "incident_id, request_hash, result_json, created_at, "
                + "processed_at) VALUES (?, ?, ?, ?, ?, ?, ?)";
        return insertAndReturnId(sql, statement -> {
            statement.setString(1, record.actionId());
            statement.setString(2, record.decision());
            statement.setString(3, record.incidentId());
            statement.setString(4, record.requestHash());
            statement.setString(5, json.write(record.resultJson()));
            statement.setString(6, formatInstant(record.createdAt()));
            statement.setString(7, formatInstant(record.processedAt()));
        });
    }

    public Optional<FeishuMessageReceiptRecord> findFeishuMessageReceipt(
        String messageId
    ) {
        return jdbc
            .query(
                "SELECT message_id, event_id, chat_id, sender_open_id, "
                    + "incident_id, created_at FROM feishu_message_receipts "
                    + "WHERE message_id = ?",
                FEISHU_RECEIPT_MAPPER,
                messageId
            )
            .stream()
            .findFirst();
    }

    public void insertFeishuMessageReceipt(
        FeishuMessageReceiptRecord receipt
    ) {
        jdbc.update(
            "INSERT INTO feishu_message_receipts (message_id, event_id, "
                + "chat_id, sender_open_id, incident_id, created_at) "
                + "VALUES (?, ?, ?, ?, ?, ?)",
            receipt.messageId(),
            receipt.eventId(),
            receipt.chatId(),
            receipt.senderOpenId(),
            receipt.incidentId(),
            formatInstant(receipt.createdAt())
        );
    }

    public Optional<IdempotencyRecord> findIdempotency(String key) {
        return jdbc
            .query(
                "SELECT \"key\", scope, request_hash, status_code, response_json, "
                    + "created_at FROM idempotency_records WHERE \"key\" = ?",
                (result, rowNum) ->
                    new IdempotencyRecord(
                        result.getString("key"),
                        result.getString("scope"),
                        result.getString("request_hash"),
                        result.getInt("status_code"),
                        readMap(result.getString("response_json")),
                        parseInstant(result.getString("created_at"))
                    ),
                key
            )
            .stream()
            .findFirst();
    }

    public void insertIdempotency(IdempotencyRecord record) {
        jdbc.update(
            "INSERT INTO idempotency_records (\"key\", scope, request_hash, "
                + "status_code, response_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            record.key(),
            record.scope(),
            record.requestHash(),
            record.statusCode(),
            json.write(record.responseJson()),
            formatInstant(record.createdAt())
        );
    }

    public List<MaintenanceWindowRecord> listActiveWindows(
        Instant referenceTime
    ) {
        return jdbc.query(
            "SELECT " + MAINTENANCE_WINDOW_COLUMNS
                + " FROM maintenance_windows "
                + "WHERE active = ? AND starts_at <= ? AND ends_at >= ?",
            MAINTENANCE_WINDOW_MAPPER,
            true,
            formatInstant(referenceTime),
            formatInstant(referenceTime)
        );
    }

    public long insertMaintenanceWindow(MaintenanceWindowRecord window) {
        var sql =
            "INSERT INTO maintenance_windows (window_id, name, machine_id, "
                + "service, alert_name, starts_at, ends_at, reason, created_by, "
                + "active, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
        return insertAndReturnId(sql, statement -> {
            statement.setString(1, window.windowId());
            statement.setString(2, window.name());
            statement.setString(3, window.machineId());
            statement.setString(4, window.service());
            statement.setString(5, window.alertName());
            statement.setString(6, formatInstant(window.startsAt()));
            statement.setString(7, formatInstant(window.endsAt()));
            statement.setString(8, window.reason());
            statement.setString(9, window.createdBy());
            statement.setBoolean(10, window.active());
            statement.setString(11, formatInstant(window.createdAt()));
        });
    }

    public Optional<MaintenanceWindowRecord> findMaintenanceWindow(
        String windowId
    ) {
        return jdbc
            .query(
                "SELECT " + MAINTENANCE_WINDOW_COLUMNS
                    + " FROM maintenance_windows WHERE window_id = ?",
                MAINTENANCE_WINDOW_MAPPER,
                windowId
            )
            .stream()
            .findFirst();
    }

    public List<MaintenanceWindowRecord> listMaintenanceWindows(
        boolean activeOnly,
        int limit,
        int offset
    ) {
        var sql = "SELECT " + MAINTENANCE_WINDOW_COLUMNS
            + " FROM maintenance_windows "
            + (activeOnly ? "WHERE active = ? " : "")
            + "ORDER BY starts_at DESC LIMIT ? OFFSET ?";
        if (activeOnly) {
            return jdbc.query(
                sql,
                MAINTENANCE_WINDOW_MAPPER,
                true,
                limit,
                offset
            );
        }
        return jdbc.query(
            sql,
            MAINTENANCE_WINDOW_MAPPER,
            limit,
            offset
        );
    }

    public int updateMaintenanceWindowActive(
        String windowId,
        boolean active
    ) {
        return jdbc.update(
            "UPDATE maintenance_windows SET active = ? WHERE window_id = ?",
            active,
            windowId
        );
    }

    public long insertChangeRecord(ChangeRecordRecord record) {
        var sql =
            "INSERT INTO change_records (change_id, source, machine_id, "
                + "service, summary, details, external_id, changed_at, "
                + "created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
        return insertAndReturnId(sql, statement -> {
            statement.setString(1, record.changeId());
            statement.setString(2, record.source());
            statement.setString(3, record.machineId());
            statement.setString(4, record.service());
            statement.setString(5, record.summary());
            statement.setString(6, json.write(record.details()));
            statement.setString(7, record.externalId());
            statement.setString(8, formatInstant(record.changedAt()));
            statement.setString(9, record.createdBy());
            statement.setString(10, formatInstant(record.createdAt()));
        });
    }

    public record ChangePage(
        List<ChangeRecordRecord> items,
        long total
    ) {}

    public ChangePage listChangeRecords(
        String machineId,
        String service,
        String source,
        Instant fromTime,
        Instant toTime,
        int limit,
        int offset
    ) {
        var where = new StringBuilder();
        var args = new ArrayList<Object>();
        if (machineId != null && !machineId.isEmpty()) {
            where.append(where.isEmpty() ? " WHERE " : " AND ")
                .append("machine_id = ?");
            args.add(machineId);
        }
        if (service != null && !service.isEmpty()) {
            where.append(where.isEmpty() ? " WHERE " : " AND ")
                .append("service = ?");
            args.add(service);
        }
        if (source != null && !source.isEmpty()) {
            where.append(where.isEmpty() ? " WHERE " : " AND ")
                .append("source = ?");
            args.add(source.toLowerCase(java.util.Locale.ROOT));
        }
        if (fromTime != null) {
            where.append(where.isEmpty() ? " WHERE " : " AND ")
                .append("changed_at >= ?");
            args.add(formatInstant(fromTime));
        }
        if (toTime != null) {
            where.append(where.isEmpty() ? " WHERE " : " AND ")
                .append("changed_at <= ?");
            args.add(formatInstant(toTime));
        }
        var total = jdbc.queryForObject(
            "SELECT COUNT(*) FROM change_records" + where,
            Long.class,
            args.toArray()
        );
        var rowArgs = new ArrayList<Object>(args);
        rowArgs.add(limit);
        rowArgs.add(offset);
        var rows = jdbc.query(
            "SELECT " + CHANGE_RECORD_COLUMNS
                + " FROM change_records" + where
                + " ORDER BY changed_at DESC, id DESC LIMIT ? OFFSET ?",
            CHANGE_RECORD_MAPPER,
            rowArgs.toArray()
        );
        return new ChangePage(
            rows,
            total == null ? 0L : total
        );
    }

    public List<ChangeRecordRecord> listRelatedChangeRecords(
        String machineId,
        String service,
        Instant windowStart,
        Instant windowEnd
    ) {
        boolean hasMachine = machineId != null && !machineId.isEmpty();
        boolean hasService = service != null && !service.isEmpty();
        if (!hasMachine && !hasService) {
            return List.of();
        }
        var clauses = new ArrayList<String>();
        var args = new ArrayList<Object>();
        args.add(formatInstant(windowStart));
        args.add(formatInstant(windowEnd));
        if (hasMachine) {
            clauses.add("machine_id = ?");
            args.add(machineId);
        }
        if (hasService) {
            clauses.add("service = ?");
            args.add(service);
        }
        return jdbc.query(
            "SELECT " + CHANGE_RECORD_COLUMNS
                + " FROM change_records "
                + "WHERE changed_at >= ? AND changed_at <= ? AND ("
                + String.join(" OR ", clauses)
                + ") ORDER BY changed_at DESC",
            CHANGE_RECORD_MAPPER,
            args.toArray()
        );
    }

    public long insertKnowledgeEntry(KnowledgeEntryRecord entry) {
        var sql =
            "INSERT INTO knowledge_entries (entry_id, kind, title, service, "
                + "alert_name, action, summary, content, status, "
                + "source_incident_id, created_by, approved_by, created_at, "
                + "updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
        return insertAndReturnId(sql, statement -> {
            statement.setString(1, entry.entryId());
            statement.setString(2, entry.kind());
            statement.setString(3, entry.title());
            statement.setString(4, entry.service());
            statement.setString(5, entry.alertName());
            statement.setString(6, entry.action());
            statement.setString(7, entry.summary());
            statement.setString(8, json.write(entry.content()));
            statement.setString(9, entry.status());
            statement.setString(10, entry.sourceIncidentId());
            statement.setString(11, entry.createdBy());
            statement.setString(12, entry.approvedBy());
            statement.setString(13, formatInstant(entry.createdAt()));
            statement.setString(14, formatInstant(entry.updatedAt()));
        });
    }

    public Optional<KnowledgeEntryRecord> findKnowledgeEntry(
        String entryId
    ) {
        return jdbc
            .query(
                "SELECT " + KNOWLEDGE_ENTRY_COLUMNS
                    + " FROM knowledge_entries WHERE entry_id = ?",
                KNOWLEDGE_ENTRY_MAPPER,
                entryId
            )
            .stream()
            .findFirst();
    }

    public Optional<KnowledgeEntryRecord> findKnowledgeBySourceIncident(
        String sourceIncidentId,
        String kind
    ) {
        return jdbc
            .query(
                "SELECT " + KNOWLEDGE_ENTRY_COLUMNS
                    + " FROM knowledge_entries "
                    + "WHERE source_incident_id = ? AND kind = ?",
                KNOWLEDGE_ENTRY_MAPPER,
                sourceIncidentId,
                kind
            )
            .stream()
            .findFirst();
    }

    public record KnowledgePage(
        List<KnowledgeEntryRecord> items,
        long total
    ) {}

    public KnowledgePage listKnowledgeEntries(
        String service,
        String alertName,
        String status,
        String kind,
        int limit,
        int offset
    ) {
        var where = new StringBuilder();
        var args = new ArrayList<Object>();
        for (var entry : new Object[][] {
            {"service", service},
            {"alert_name", alertName},
            {"status", status},
            {"kind", kind}
        }) {
            var value = entry[1];
            if (value instanceof String text && !text.isEmpty()) {
                where.append(
                    where.isEmpty() ? " WHERE " : " AND "
                ).append(entry[0]).append(" = ?");
                args.add(text);
            }
        }
        var total = jdbc.queryForObject(
            "SELECT COUNT(*) FROM knowledge_entries" + where,
            Long.class,
            args.toArray()
        );
        var rowArgs = new ArrayList<Object>(args);
        rowArgs.add(limit);
        rowArgs.add(offset);
        var rows = jdbc.query(
            "SELECT " + KNOWLEDGE_ENTRY_COLUMNS
                + " FROM knowledge_entries" + where
                + " ORDER BY created_at DESC LIMIT ? OFFSET ?",
            KNOWLEDGE_ENTRY_MAPPER,
            rowArgs.toArray()
        );
        return new KnowledgePage(
            rows,
            total == null ? 0L : total
        );
    }

    public int updateKnowledgeEntryApproval(
        String entryId,
        String status,
        String approvedBy,
        Instant updatedAt
    ) {
        return jdbc.update(
            "UPDATE knowledge_entries SET status = ?, approved_by = ?, "
                + "updated_at = ? WHERE entry_id = ?",
            status,
            approvedBy,
            formatInstant(updatedAt),
            entryId
        );
    }

    public Optional<MachineRow> resolveMachineByIdentifier(String identifier) {
        return jdbc
            .query(
                "SELECT machine_id, name, address, aliases, enabled FROM machines",
                (result, rowNum) ->
                    new MachineIdentifiers(
                        result.getString("machine_id"),
                        result.getString("name"),
                        result.getString("address"),
                        readList(result.getString("aliases")),
                        result.getBoolean("enabled")
                    )
            )
            .stream()
            .filter(row -> row.matches(identifier))
            .map(row -> new MachineRow(row.machineId(), row.enabled()))
            .findFirst();
    }

    public Optional<MachineRow> findMachineByMachineId(String machineId) {
        return jdbc
            .query(
                "SELECT machine_id, enabled FROM machines WHERE machine_id = ?",
                (result, rowNum) ->
                    new MachineRow(
                        result.getString("machine_id"),
                        result.getBoolean("enabled")
                    ),
                machineId
            )
            .stream()
            .findFirst();
    }

    public record MachineRow(String machineId, boolean enabled) {}

    public record MachineIdentifiers(
        String machineId,
        String name,
        String address,
        List<String> aliases,
        boolean enabled
    ) {

        public boolean matches(String identifier) {
            return identifier.equals(machineId)
                || identifier.equals(name)
                || identifier.equals(address)
                || aliases.contains(identifier);
        }

        public List<String> allIdentifiers() {
            var result = new ArrayList<String>();
            result.add(machineId);
            if (name != null) {
                result.add(name);
            }
            if (address != null) {
                result.add(address);
            }
            result.addAll(aliases);
            return result;
        }
    }

    public Optional<MachineIdentifiers> findMachineIdentifiers(String machineId) {
        return jdbc
            .query(
                "SELECT machine_id, name, address, aliases, enabled FROM machines "
                    + "WHERE machine_id = ?",
                (result, rowNum) ->
                    new MachineIdentifiers(
                        result.getString("machine_id"),
                        result.getString("name"),
                        result.getString("address"),
                        readList(result.getString("aliases")),
                        result.getBoolean("enabled")
                    ),
                machineId
            )
            .stream()
            .findFirst();
    }

    public long insertOutbox(
        String eventType,
        String aggregateType,
        String aggregateId,
        Map<String, Object> payload,
        Instant now
    ) {
        var eventId = "OUT-" + UUID.randomUUID().toString()
            .replace("-", "")
            .substring(0, 16)
            .toUpperCase();
        jdbc.update(
            "INSERT INTO outbox_events (event_id, event_type, aggregate_type, "
                + "aggregate_id, payload, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            eventId,
            truncate(eventType, 64),
            truncate(aggregateType, 64),
            truncate(aggregateId, 80),
            json.write(payload == null ? Map.of() : payload),
            formatInstant(now)
        );
        return 0;
    }

    public Optional<JobRecord> findJobByJobId(String jobId) {
        return jdbc
            .query(
                "SELECT " + JOB_COLUMNS + " FROM jobs WHERE job_id = ?",
                JOB_MAPPER,
                jobId
            )
            .stream()
            .findFirst();
    }

    public Optional<JobRecord> findJobByIdempotencyKey(String idempotencyKey) {
        return jdbc
            .query(
                "SELECT " + JOB_COLUMNS + " FROM jobs WHERE idempotency_key = ?",
                JOB_MAPPER,
                idempotencyKey
            )
            .stream()
            .findFirst();
    }

    public long insertJob(JobRecord job) {
        var sql =
            "INSERT INTO jobs (job_id, incident_id, machine_id, source, action, "
                + "target, params, params_hash, risk_level, status, "
                + "idempotency_key, lease_token_hash, lease_expires_at, "
                + "lease_seconds, attempts, max_attempts, requested_by, result, "
                + "error, exit_code, log_summary, created_at, updated_at, "
                + "claimed_at, started_at, finished_at) "
                + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, "
                + "?, ?, ?, ?, ?, ?, ?, ?, ?)";
        return insertAndReturnId(sql, statement -> {
            statement.setString(1, job.jobId());
            statement.setString(2, job.incidentId());
            statement.setString(3, job.machineId());
            statement.setString(4, job.source());
            statement.setString(5, job.action());
            statement.setString(6, job.target());
            statement.setString(7, json.write(job.params() == null ? Map.of() : job.params()));
            statement.setString(8, job.paramsHash());
            statement.setString(9, job.riskLevel());
            statement.setString(10, job.status());
            statement.setString(11, job.idempotencyKey());
            statement.setString(12, job.leaseTokenHash());
            statement.setString(
                13,
                job.leaseExpiresAt() == null
                    ? null
                    : formatInstant(job.leaseExpiresAt())
            );
            statement.setInt(14, job.leaseSeconds());
            statement.setInt(15, job.attempts());
            statement.setInt(16, job.maxAttempts());
            statement.setString(17, job.requestedBy());
            setNullableJson(statement, 18, job.result());
            setNullableJson(statement, 19, job.error());
            if (job.exitCode() == null) {
                statement.setNull(20, Types.INTEGER);
            } else {
                statement.setInt(20, job.exitCode());
            }
            statement.setString(21, job.logSummary());
            statement.setString(22, formatInstant(job.createdAt()));
            statement.setString(23, formatInstant(job.updatedAt()));
            statement.setString(
                24,
                job.claimedAt() == null ? null : formatInstant(job.claimedAt())
            );
            statement.setString(
                25,
                job.startedAt() == null ? null : formatInstant(job.startedAt())
            );
            statement.setString(
                26,
                job.finishedAt() == null ? null : formatInstant(job.finishedAt())
            );
        });
    }

    public long insertJobLog(
        String jobId,
        String incidentId,
        String level,
        String message,
        Object data,
        Instant createdAt
    ) {
        var sql =
            "INSERT INTO job_logs (job_id, incident_id, level, message, data, "
                + "created_at) VALUES (?, ?, ?, ?, ?, ?)";
        return insertAndReturnId(sql, statement -> {
            statement.setString(1, jobId);
            statement.setString(2, incidentId);
            statement.setString(3, level);
            statement.setString(4, message);
            setNullableJsonValue(statement, 5, data);
            statement.setString(6, formatInstant(createdAt));
        });
    }

    public void updateJob(JobRecord job) {
        jdbc.update(
            "UPDATE jobs SET incident_id = ?, machine_id = ?, source = ?, "
                + "action = ?, target = ?, params = ?, params_hash = ?, "
                + "risk_level = ?, status = ?, idempotency_key = ?, "
                + "lease_token_hash = ?, lease_expires_at = ?, "
                + "lease_seconds = ?, attempts = ?, max_attempts = ?, "
                + "requested_by = ?, result = ?, error = ?, exit_code = ?, "
                + "log_summary = ?, updated_at = ?, claimed_at = ?, "
                + "started_at = ?, finished_at = ? WHERE job_id = ?",
            job.incidentId(),
            job.machineId(),
            job.source(),
            job.action(),
            job.target(),
            json.write(job.params() == null ? Map.of() : job.params()),
            job.paramsHash(),
            job.riskLevel(),
            job.status(),
            job.idempotencyKey(),
            job.leaseTokenHash(),
            job.leaseExpiresAt() == null
                ? null
                : formatInstant(job.leaseExpiresAt()),
            job.leaseSeconds(),
            job.attempts(),
            job.maxAttempts(),
            job.requestedBy(),
            json.writeOrNull(job.result()),
            json.writeOrNull(job.error()),
            job.exitCode(),
            job.logSummary(),
            formatInstant(job.updatedAt()),
            job.claimedAt() == null ? null : formatInstant(job.claimedAt()),
            job.startedAt() == null ? null : formatInstant(job.startedAt()),
            job.finishedAt() == null ? null : formatInstant(job.finishedAt()),
            job.jobId()
        );
    }

    public Optional<JobRecord> findClaimableJob(
        String machineId,
        List<String> identifiers
    ) {
        var args = new ArrayList<Object>();
        args.add("QUEUED");
        args.add(machineId);
        if (identifiers.isEmpty()) {
            return Optional.empty();
        }
        var placeholders = String.join(
            ", ",
            identifiers.stream().map(item -> "?").toList()
        );
        args.addAll(identifiers);
        return jdbc
            .query(
                "SELECT " + JOB_COLUMNS
                    + " FROM jobs WHERE status = ? AND (machine_id = ? "
                    + "OR (machine_id IS NULL AND target IN (" + placeholders + "))) "
                    + "ORDER BY created_at ASC LIMIT 1",
                JOB_MAPPER,
                args.toArray()
            )
            .stream()
            .findFirst();
    }

    public int claimJob(
        String jobId,
        String machineId,
        String leaseTokenHash,
        Instant leaseExpiresAt,
        int leaseSeconds,
        Instant now
    ) {
        return jdbc.update(
            "UPDATE jobs SET status = ?, machine_id = ?, lease_token_hash = ?, "
                + "lease_expires_at = ?, lease_seconds = ?, "
                + "attempts = attempts + 1, claimed_at = ?, updated_at = ? "
                + "WHERE job_id = ? AND status = ?",
            "CLAIMED",
            machineId,
            leaseTokenHash,
            formatInstant(leaseExpiresAt),
            leaseSeconds,
            formatInstant(now),
            formatInstant(now),
            jobId,
            "QUEUED"
        );
    }

    public List<JobRecord> listJobs(
        String status,
        String incidentId,
        String machineId,
        int limit,
        int offset
    ) {
        var conditions = new ArrayList<String>();
        var args = new ArrayList<Object>();
        if (status != null && !status.isEmpty()) {
            conditions.add("status = ?");
            args.add(status);
        }
        if (incidentId != null && !incidentId.isEmpty()) {
            conditions.add("incident_id = ?");
            args.add(incidentId);
        }
        if (machineId != null && !machineId.isEmpty()) {
            conditions.add("machine_id = ?");
            args.add(machineId);
        }
        var where = conditions.isEmpty()
            ? ""
            : " WHERE " + String.join(" AND ", conditions);
        args.add(limit);
        args.add(offset);
        return jdbc.query(
            "SELECT " + JOB_COLUMNS + " FROM jobs" + where
                + " ORDER BY created_at DESC LIMIT ? OFFSET ?",
            JOB_MAPPER,
            args.toArray()
        );
    }

    public List<JobRecord> listExpiredLeaseJobs(Instant now) {
        return jdbc.query(
            "SELECT " + JOB_COLUMNS
                + " FROM jobs WHERE status IN (?, ?) "
                + "AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?",
            JOB_MAPPER,
            "CLAIMED",
            "RUNNING",
            formatInstant(now)
        );
    }

    public List<JobLogRecord> listJobLogs(
        String jobId,
        long afterId,
        int limit
    ) {
        return jdbc.query(
            "SELECT id, job_id, incident_id, level, message, data, created_at "
                + "FROM job_logs WHERE job_id = ? AND id > ? "
                + "ORDER BY id ASC LIMIT ?",
            JOB_LOG_MAPPER,
            jobId,
            afterId,
            limit
        );
    }

    public List<JobLogRecord> listIncidentLogs(
        String incidentId,
        long afterId,
        int limit
    ) {
        return jdbc.query(
            "SELECT id, job_id, incident_id, level, message, data, created_at "
                + "FROM job_logs WHERE incident_id = ? AND id > ? "
                + "ORDER BY id ASC LIMIT ?",
            JOB_LOG_MAPPER,
            incidentId,
            afterId,
            limit
        );
    }

    private static final RowMapper<JobLogRecord> JOB_LOG_MAPPER =
        (result, rowNum) ->
            new JobLogRecord(
                result.getLong("id"),
                result.getString("job_id"),
                result.getString("incident_id"),
                result.getString("level"),
                result.getString("message"),
                readMap(result.getString("data")),
                parseInstant(result.getString("created_at"))
            );

    private static final String JOB_COLUMNS =
        "id, job_id, incident_id, machine_id, source, action, target, params, "
            + "params_hash, risk_level, status, idempotency_key, "
            + "lease_token_hash, lease_expires_at, lease_seconds, attempts, "
            + "max_attempts, requested_by, result, error, exit_code, "
            + "log_summary, created_at, updated_at, claimed_at, started_at, "
            + "finished_at";

    private static final RowMapper<JobRecord> JOB_MAPPER =
        (result, rowNum) ->
            new JobRecord(
                result.getLong("id"),
                result.getString("job_id"),
                result.getString("incident_id"),
                result.getString("machine_id"),
                result.getString("source"),
                result.getString("action"),
                result.getString("target"),
                readMap(result.getString("params")),
                result.getString("params_hash"),
                result.getString("risk_level"),
                result.getString("status"),
                result.getString("idempotency_key"),
                result.getString("lease_token_hash"),
                parseInstant(result.getString("lease_expires_at")),
                result.getInt("lease_seconds"),
                result.getInt("attempts"),
                result.getInt("max_attempts"),
                result.getString("requested_by"),
                readMap(result.getString("result")),
                readMap(result.getString("error")),
                nullableInt(result, "exit_code"),
                result.getString("log_summary"),
                parseInstant(result.getString("created_at")),
                parseInstant(result.getString("updated_at")),
                parseInstant(result.getString("claimed_at")),
                parseInstant(result.getString("started_at")),
                parseInstant(result.getString("finished_at"))
            );

    private static Integer nullableInt(
        java.sql.ResultSet result,
        String column
    ) throws java.sql.SQLException {
        int value = result.getInt(column);
        return result.wasNull() ? null : value;
    }

    private static final RowMapper<IncidentEventRecord> EVENT_MAPPER =
        (result, rowNum) ->
            new IncidentEventRecord(
                result.getLong("id"),
                result.getString("incident_id"),
                result.getString("event_type"),
                result.getString("stage"),
                readValue(result.getString("input")),
                readValue(result.getString("output")),
                result.getString("operator"),
                result.getString("request_id"),
                parseInstant(result.getString("created_at"))
            );

    private static final String APPROVAL_COLUMNS =
        "id, approval_id, incident_id, action_kind, approved_action, "
            + "approved_params_hash, approved_params, approved_by, decision, "
            + "expires_at, created_at, decided_at, reason, "
            + "notification_action_id, reminded_at";

    private static final RowMapper<IncidentApprovalRecord> APPROVAL_MAPPER =
        (result, rowNum) ->
            new IncidentApprovalRecord(
                result.getLong("id"),
                result.getString("approval_id"),
                result.getString("incident_id"),
                result.getString("action_kind"),
                result.getString("approved_action"),
                result.getString("approved_params_hash"),
                readMap(result.getString("approved_params")),
                result.getString("approved_by"),
                result.getString("decision"),
                parseInstant(result.getString("expires_at")),
                parseInstant(result.getString("created_at")),
                parseInstant(result.getString("decided_at")),
                result.getString("reason"),
                result.getString("notification_action_id"),
                parseInstant(result.getString("reminded_at"))
            );

    private static final List<String> ACTIVE_STATUSES = List.of(
        "RECEIVED",
        "REMEDIATING",
        "VERIFYING",
        "AI_ANALYZING",
        "AWAITING_HUMAN",
        "ESCALATED",
        "FAILED"
    );

    private long insertAndReturnId(
        String sql,
        Binder binder
    ) {
        var keyHolder = new GeneratedKeyHolder();
        jdbc.update(connection -> {
            PreparedStatement statement = connection.prepareStatement(
                sql,
                Statement.RETURN_GENERATED_KEYS
            );
            binder.bind(statement);
            return statement;
        }, keyHolder);
        Number key = keyHolder.getKey();
        if (key == null) {
            throw new IllegalStateException("Insert did not return a generated key");
        }
        return key.longValue();
    }

    @FunctionalInterface
    private interface Binder {
        void bind(PreparedStatement statement) throws java.sql.SQLException;
    }

    private void setNullableJson(
        PreparedStatement statement,
        int index,
        Map<String, Object> value
    ) throws java.sql.SQLException {
        setNullableJsonValue(statement, index, value);
    }

    private void setNullableJsonValue(
        PreparedStatement statement,
        int index,
        Object value
    ) throws java.sql.SQLException {
        if (value == null) {
            statement.setNull(index, Types.VARCHAR);
        } else {
            statement.setString(index, json.write(value));
        }
    }

    public Map<String, Object> readJsonMap(String json) {
        return readMap(json);
    }

    public Object readJsonValue(String json) {
        return readValue(json);
    }

    private static Map<String, Object> readMap(String value) {
        return value == null ? null : STATIC_JSON.readMap(value);
    }

    private static Object readValue(String value) {
        return value == null ? null : STATIC_JSON.readValue(value);
    }

    private static List<String> readList(String value) {
        if (value == null || value.isBlank()) {
            return List.of();
        }
        var parsed = STATIC_JSON.readValue(value);
        if (parsed instanceof List<?> list) {
            return list.stream().map(String::valueOf).toList();
        }
        return List.of();
    }

    private static Instant parseInstant(String value) {
        return Timestamps.parseDatetime(value);
    }

    private static String formatInstant(Instant value) {
        return Timestamps.isoformatZ(value);
    }

    private static String truncate(String value, int maxLength) {
        if (value == null) {
            return null;
        }
        return value.length() <= maxLength
            ? value
            : value.substring(0, maxLength);
    }

}
