package dev.lanshi.aiops.infrastructure.persistence;

import dev.lanshi.aiops.domain.time.Timestamps;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import java.sql.PreparedStatement;
import java.sql.Statement;
import java.sql.Types;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.stereotype.Repository;

/**
 * JDBC repository for daily network attack stats and network security events.
 */
@Repository
public final class NetworkSecurityRepository {

    private static final String ATTACK_COLUMNS =
        "id, machine_id, day, attempts, blocked, unique_sources, "
            + "unique_blocked_sources, top_sources, source_ips, by_type, "
            + "by_sensor, by_action, source, collected_by, collected_at, "
            + "updated_at";
    private static final String EVENT_COLUMNS =
        "id, event_id, external_id, fingerprint, source, sensor, event_type, "
            + "severity, status, action, src_ip, dst_ip, dst_port, protocol, "
            + "rule_id, machine_id, target, details, occurred_at, "
            + "first_seen_at, last_seen_at, occurrences, incident_id, "
            + "status_note, created_by, acknowledged_by, acknowledged_at, "
            + "closed_at, created_at, updated_at";

    private final JdbcTemplate jdbc;
    private final JsonCodec json;
    private final RowMapper<NetworkAttackDailyStatRecord> attackMapper;
    private final RowMapper<NetworkSecurityEventRecord> eventMapper;
    private final RowMapper<NetworkBlockRuleRecord> blockRuleMapper;

    public NetworkSecurityRepository(Database database, JsonCodec json) {
        this.jdbc = database.jdbc();
        this.json = json;
        this.attackMapper = (result, rowNum) ->
            new NetworkAttackDailyStatRecord(
                result.getLong("id"),
                result.getString("machine_id"),
                LocalDate.parse(result.getString("day")),
                result.getInt("attempts"),
                result.getInt("blocked"),
                result.getInt("unique_sources"),
                result.getInt("unique_blocked_sources"),
                readMapList(result.getString("top_sources")),
                readStringList(result.getString("source_ips")),
                readMap(result.getString("by_type")),
                readMap(result.getString("by_sensor")),
                readMap(result.getString("by_action")),
                result.getString("source"),
                result.getString("collected_by"),
                parseInstant(result.getString("collected_at")),
                parseInstant(result.getString("updated_at"))
            );
        this.eventMapper = (result, rowNum) ->
            new NetworkSecurityEventRecord(
                result.getLong("id"),
                result.getString("event_id"),
                result.getString("external_id"),
                result.getString("fingerprint"),
                result.getString("source"),
                result.getString("sensor"),
                result.getString("event_type"),
                result.getString("severity"),
                result.getString("status"),
                result.getString("action"),
                result.getString("src_ip"),
                result.getString("dst_ip"),
                nullableInt(result, "dst_port"),
                result.getString("protocol"),
                result.getString("rule_id"),
                result.getString("machine_id"),
                result.getString("target"),
                readMap(result.getString("details")),
                parseInstant(result.getString("occurred_at")),
                parseInstant(result.getString("first_seen_at")),
                parseInstant(result.getString("last_seen_at")),
                result.getInt("occurrences"),
                result.getString("incident_id"),
                result.getString("status_note"),
                result.getString("created_by"),
                result.getString("acknowledged_by"),
                parseInstant(result.getString("acknowledged_at")),
                parseInstant(result.getString("closed_at")),
                parseInstant(result.getString("created_at")),
                parseInstant(result.getString("updated_at"))
            );
        this.blockRuleMapper = (result, rowNum) ->
            new NetworkBlockRuleRecord(
                result.getLong("id"),
                result.getString("rule_id"),
                result.getString("indicator"),
                result.getString("indicator_type"),
                result.getString("reason"),
                result.getString("source_event_id"),
                result.getString("status"),
                result.getString("created_by"),
                result.getString("approved_by"),
                parseInstant(result.getString("created_at")),
                parseInstant(result.getString("approved_at")),
                parseInstant(result.getString("expires_at")),
                result.getString("revoked_by"),
                parseInstant(result.getString("revoked_at")),
                parseInstant(result.getString("updated_at"))
            );
    }

    public Optional<NetworkAttackDailyStatRecord> findAttackStat(
        String machineId,
        LocalDate day
    ) {
        return jdbc
            .query(
                "SELECT " + ATTACK_COLUMNS + " FROM network_attack_daily_stats "
                    + "WHERE machine_id = ? AND day = ?",
                attackMapper,
                machineId,
                day.toString()
            )
            .stream()
            .findFirst();
    }

    public long insertAttackStat(NetworkAttackDailyStatRecord stat) {
        var sql =
            "INSERT INTO network_attack_daily_stats (machine_id, day, attempts, "
                + "blocked, unique_sources, unique_blocked_sources, top_sources, "
                + "source_ips, by_type, by_sensor, by_action, source, "
                + "collected_by, collected_at, updated_at) "
                + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
        var keyHolder = new GeneratedKeyHolder();
        jdbc.update(connection -> {
            PreparedStatement statement = connection.prepareStatement(
                sql,
                Statement.RETURN_GENERATED_KEYS
            );
            statement.setString(1, stat.machineId());
            statement.setString(2, stat.day().toString());
            statement.setInt(3, stat.attempts());
            statement.setInt(4, stat.blocked());
            statement.setInt(5, stat.uniqueSources());
            statement.setInt(6, stat.uniqueBlockedSources());
            statement.setString(7, json.write(stat.topSources()));
            statement.setString(8, json.write(stat.sourceIps()));
            statement.setString(9, json.write(stat.byType()));
            statement.setString(10, json.write(stat.bySensor()));
            statement.setString(11, json.write(stat.byAction()));
            statement.setString(12, stat.source());
            statement.setString(13, stat.collectedBy());
            statement.setString(14, formatInstant(stat.collectedAt()));
            statement.setString(15, formatInstant(stat.updatedAt()));
            return statement;
        }, keyHolder);
        return keyHolder.getKey().longValue();
    }

    public void updateAttackStat(NetworkAttackDailyStatRecord stat) {
        jdbc.update(
            "UPDATE network_attack_daily_stats SET attempts = ?, blocked = ?, "
                + "unique_sources = ?, unique_blocked_sources = ?, "
                + "top_sources = ?, source_ips = ?, by_type = ?, by_sensor = ?, "
                + "by_action = ?, source = ?, collected_by = ?, "
                + "collected_at = ?, updated_at = ? WHERE id = ?",
            stat.attempts(),
            stat.blocked(),
            stat.uniqueSources(),
            stat.uniqueBlockedSources(),
            json.write(stat.topSources()),
            json.write(stat.sourceIps()),
            json.write(stat.byType()),
            json.write(stat.bySensor()),
            json.write(stat.byAction()),
            stat.source(),
            stat.collectedBy(),
            formatInstant(stat.collectedAt()),
            formatInstant(stat.updatedAt()),
            stat.id()
        );
    }

    public List<NetworkAttackDailyStatRecord> listAttackStats(
        List<String> machineIds,
        String machineId,
        LocalDate start,
        LocalDate end
    ) {
        var conditions = new ArrayList<String>();
        var args = new ArrayList<Object>();
        conditions.add("day >= ?");
        args.add(start.toString());
        conditions.add("day <= ?");
        args.add(end.toString());
        if (machineId != null && !machineId.isEmpty()) {
            conditions.add("machine_id = ?");
            args.add(machineId);
        }
        if (machineIds != null) {
            if (machineIds.isEmpty()) {
                conditions.add("1 = 0");
            } else {
                conditions.add(
                    "machine_id IN ("
                        + String.join(", ", machineIds.stream().map(item -> "?").toList())
                        + ")"
                );
                args.addAll(machineIds);
            }
        }
        return jdbc.query(
            "SELECT " + ATTACK_COLUMNS
                + " FROM network_attack_daily_stats WHERE "
                + String.join(" AND ", conditions)
                + " ORDER BY day DESC, machine_id ASC",
            attackMapper,
            args.toArray()
        );
    }

    public Optional<NetworkSecurityEventRecord> findEventByFingerprint(
        String fingerprint
    ) {
        return jdbc
            .query(
                "SELECT " + EVENT_COLUMNS
                    + " FROM network_security_events WHERE fingerprint = ?",
                eventMapper,
                fingerprint
            )
            .stream()
            .findFirst();
    }

    public Optional<NetworkSecurityEventRecord> findEventByEventId(
        String eventId
    ) {
        return jdbc
            .query(
                "SELECT " + EVENT_COLUMNS
                    + " FROM network_security_events WHERE event_id = ?",
                eventMapper,
                eventId
            )
            .stream()
            .findFirst();
    }

    public void updateEvent(NetworkSecurityEventRecord event) {
        jdbc.update(
            "UPDATE network_security_events SET severity = ?, status = ?, "
                + "machine_id = ?, details = ?, last_seen_at = ?, "
                + "occurrences = ?, incident_id = ?, status_note = ?, "
                + "acknowledged_by = ?, acknowledged_at = ?, closed_at = ?, "
                + "updated_at = ? WHERE id = ?",
            event.severity(),
            event.status(),
            event.machineId(),
            json.write(event.details() == null ? Map.of() : event.details()),
            formatInstant(event.lastSeenAt()),
            event.occurrences(),
            event.incidentId(),
            event.statusNote(),
            event.acknowledgedBy(),
            event.acknowledgedAt() == null
                ? null
                : formatInstant(event.acknowledgedAt()),
            event.closedAt() == null ? null : formatInstant(event.closedAt()),
            formatInstant(event.updatedAt()),
            event.id()
        );
    }

    public long insertEvent(NetworkSecurityEventRecord event) {
        var sql =
            "INSERT INTO network_security_events (event_id, external_id, "
                + "fingerprint, source, sensor, event_type, severity, status, "
                + "action, src_ip, dst_ip, dst_port, protocol, rule_id, "
                + "machine_id, target, details, occurred_at, first_seen_at, "
                + "last_seen_at, occurrences, incident_id, status_note, "
                + "created_by, acknowledged_by, acknowledged_at, closed_at, "
                + "created_at, updated_at) "
                + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, "
                + "?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
        var keyHolder = new GeneratedKeyHolder();
        jdbc.update(connection -> {
            PreparedStatement statement = connection.prepareStatement(
                sql,
                Statement.RETURN_GENERATED_KEYS
            );
            int i = 1;
            statement.setString(i++, event.eventId());
            statement.setString(i++, event.externalId());
            statement.setString(i++, event.fingerprint());
            statement.setString(i++, event.source());
            statement.setString(i++, event.sensor());
            statement.setString(i++, event.eventType());
            statement.setString(i++, event.severity());
            statement.setString(i++, event.status());
            statement.setString(i++, event.action());
            statement.setString(i++, event.srcIp());
            statement.setString(i++, event.dstIp());
            if (event.dstPort() == null) {
                statement.setNull(i++, Types.INTEGER);
            } else {
                statement.setInt(i++, event.dstPort());
            }
            statement.setString(i++, event.protocol());
            statement.setString(i++, event.ruleId());
            statement.setString(i++, event.machineId());
            statement.setString(i++, event.target());
            statement.setString(
                i++,
                json.write(event.details() == null ? Map.of() : event.details())
            );
            statement.setString(i++, formatInstant(event.occurredAt()));
            statement.setString(i++, formatInstant(event.firstSeenAt()));
            statement.setString(i++, formatInstant(event.lastSeenAt()));
            statement.setInt(i++, event.occurrences());
            statement.setString(i++, event.incidentId());
            statement.setString(i++, event.statusNote());
            statement.setString(i++, event.createdBy());
            statement.setString(i++, event.acknowledgedBy());
            statement.setString(
                i++,
                event.acknowledgedAt() == null
                    ? null
                    : formatInstant(event.acknowledgedAt())
            );
            statement.setString(
                i++,
                event.closedAt() == null ? null : formatInstant(event.closedAt())
            );
            statement.setString(i++, formatInstant(event.createdAt()));
            statement.setString(i, formatInstant(event.updatedAt()));
            return statement;
        }, keyHolder);
        return keyHolder.getKey().longValue();
    }

    public void updateEventAggregation(
        long id,
        int occurrences,
        Instant lastSeenAt,
        String severity,
        Map<String, Object> details,
        Instant updatedAt
    ) {
        jdbc.update(
            "UPDATE network_security_events SET occurrences = ?, "
                + "last_seen_at = ?, severity = ?, details = ?, updated_at = ? "
                + "WHERE id = ?",
            occurrences,
            formatInstant(lastSeenAt),
            severity,
            json.write(details == null ? Map.of() : details),
            formatInstant(updatedAt),
            id
        );
    }

    public List<NetworkSecurityEventRecord> listEvents(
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
        var filters = eventFilters(
            severity,
            status,
            sensor,
            source,
            machineId,
            machineIds,
            fromTime,
            toTime
        );
        var args = filters.args();
        args.add(limit);
        args.add(offset);
        return jdbc.query(
            "SELECT " + EVENT_COLUMNS + " FROM network_security_events"
                + filters.where()
                + " ORDER BY occurred_at DESC, id DESC LIMIT ? OFFSET ?",
            eventMapper,
            args.toArray()
        );
    }

    // ------------------------------------------------------------------ block rules

    private static final String BLOCK_COLUMNS =
        "id, rule_id, indicator, indicator_type, reason, source_event_id, "
            + "status, created_by, approved_by, created_at, approved_at, "
            + "expires_at, revoked_by, revoked_at, updated_at";

    public Optional<NetworkBlockRuleRecord> findBlockRule(String ruleId) {
        return jdbc
            .query(
                "SELECT " + BLOCK_COLUMNS
                    + " FROM network_block_rules WHERE rule_id = ?",
                blockRuleMapper,
                ruleId
            )
            .stream()
            .findFirst();
    }

    public List<NetworkBlockRuleRecord> listBlockRules() {
        return jdbc.query(
            "SELECT " + BLOCK_COLUMNS
                + " FROM network_block_rules ORDER BY created_at DESC, id DESC",
            blockRuleMapper
        );
    }

    public long insertBlockRule(NetworkBlockRuleRecord rule) {
        var sql =
            "INSERT INTO network_block_rules (rule_id, indicator, "
                + "indicator_type, reason, source_event_id, status, created_by, "
                + "approved_by, created_at, approved_at, expires_at, "
                + "revoked_by, revoked_at, updated_at) "
                + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
        var keyHolder = new GeneratedKeyHolder();
        jdbc.update(connection -> {
            PreparedStatement statement = connection.prepareStatement(
                sql,
                Statement.RETURN_GENERATED_KEYS
            );
            statement.setString(1, rule.ruleId());
            statement.setString(2, rule.indicator());
            statement.setString(3, rule.indicatorType());
            statement.setString(4, rule.reason());
            statement.setString(5, rule.sourceEventId());
            statement.setString(6, rule.status());
            statement.setString(7, rule.createdBy());
            statement.setString(8, rule.approvedBy());
            statement.setString(9, formatInstant(rule.createdAt()));
            statement.setString(
                10,
                rule.approvedAt() == null ? null : formatInstant(rule.approvedAt())
            );
            statement.setString(
                11,
                rule.expiresAt() == null ? null : formatInstant(rule.expiresAt())
            );
            statement.setString(12, rule.revokedBy());
            statement.setString(
                13,
                rule.revokedAt() == null ? null : formatInstant(rule.revokedAt())
            );
            statement.setString(14, formatInstant(rule.updatedAt()));
            return statement;
        }, keyHolder);
        return keyHolder.getKey().longValue();
    }

    public void updateBlockRule(NetworkBlockRuleRecord rule) {
        jdbc.update(
            "UPDATE network_block_rules SET indicator = ?, indicator_type = ?, "
                + "reason = ?, source_event_id = ?, status = ?, "
                + "approved_by = ?, approved_at = ?, expires_at = ?, "
                + "revoked_by = ?, revoked_at = ?, updated_at = ? "
                + "WHERE id = ?",
            rule.indicator(),
            rule.indicatorType(),
            rule.reason(),
            rule.sourceEventId(),
            rule.status(),
            rule.approvedBy(),
            rule.approvedAt() == null
                ? null
                : formatInstant(rule.approvedAt()),
            rule.expiresAt() == null
                ? null
                : formatInstant(rule.expiresAt()),
            rule.revokedBy(),
            rule.revokedAt() == null
                ? null
                : formatInstant(rule.revokedAt()),
            formatInstant(rule.updatedAt()),
            rule.id()
        );
    }

    public long countEvents(
        String severity,
        String status,
        String sensor,
        String source,
        String machineId,
        List<String> machineIds,
        Instant fromTime,
        Instant toTime
    ) {
        var filters = eventFilters(
            severity,
            status,
            sensor,
            source,
            machineId,
            machineIds,
            fromTime,
            toTime
        );
        Long count = jdbc.queryForObject(
            "SELECT COUNT(*) FROM network_security_events" + filters.where(),
            Long.class,
            filters.args().toArray()
        );
        return count == null ? 0 : count;
    }

    private record EventFilters(String where, List<Object> args) {}

    private static EventFilters eventFilters(
        String severity,
        String status,
        String sensor,
        String source,
        String machineId,
        List<String> machineIds,
        Instant fromTime,
        Instant toTime
    ) {
        var conditions = new ArrayList<String>();
        var args = new ArrayList<Object>();
        if (severity != null && !severity.isBlank()) {
            conditions.add("severity = ?");
            args.add(severity.strip().toLowerCase());
        }
        if (status != null && !status.isBlank()) {
            conditions.add("status = ?");
            args.add(status.strip().toLowerCase());
        }
        if (sensor != null && !sensor.isBlank()) {
            conditions.add("sensor = ?");
            args.add(sensor.strip().toLowerCase());
        }
        if (source != null && !source.isBlank()) {
            conditions.add("source = ?");
            args.add(source.strip().toLowerCase());
        }
        if (machineId != null && !machineId.isBlank()) {
            conditions.add("machine_id = ?");
            args.add(machineId);
        }
        if (machineIds != null) {
            if (machineIds.isEmpty()) {
                conditions.add("1 = 0");
            } else {
                conditions.add(
                    "machine_id IN ("
                        + String.join(", ", machineIds.stream().map(item -> "?").toList())
                        + ")"
                );
                args.addAll(machineIds);
            }
        }
        if (fromTime != null) {
            conditions.add("occurred_at >= ?");
            args.add(formatInstant(fromTime));
        }
        if (toTime != null) {
            conditions.add("occurred_at <= ?");
            args.add(formatInstant(toTime));
        }
        var where = conditions.isEmpty()
            ? ""
            : " WHERE " + String.join(" AND ", conditions);
        return new EventFilters(where, args);
    }

    private List<Map<String, Object>> readMapList(String value) {
        if (value == null || value.isBlank()) {
            return List.of();
        }
        var parsed = json.readValue(value);
        if (!(parsed instanceof List<?> list)) {
            return List.of();
        }
        var result = new ArrayList<Map<String, Object>>();
        for (var item : list) {
            if (item instanceof Map<?, ?> map) {
                var copy = new LinkedHashMap<String, Object>();
                map.forEach((key, itemValue) -> copy.put(String.valueOf(key), itemValue));
                result.add(copy);
            }
        }
        return List.copyOf(result);
    }

    private List<String> readStringList(String value) {
        if (value == null || value.isBlank()) {
            return List.of();
        }
        var parsed = json.readValue(value);
        if (parsed instanceof List<?> list) {
            return list.stream().map(String::valueOf).toList();
        }
        return List.of();
    }

    private Map<String, Object> readMap(String value) {
        if (value == null || value.isBlank()) {
            return Map.of();
        }
        return json.readMap(value);
    }

    private static Integer nullableInt(
        java.sql.ResultSet result,
        String column
    ) throws java.sql.SQLException {
        int value = result.getInt(column);
        return result.wasNull() ? null : value;
    }

    private static Instant parseInstant(String value) {
        return Timestamps.parseDatetime(value);
    }

    private static String formatInstant(Instant value) {
        return Timestamps.isoformatZ(value);
    }
}
