package dev.lanshi.aiops.infrastructure.persistence;

import dev.lanshi.aiops.domain.time.Timestamps;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import java.sql.PreparedStatement;
import java.sql.Statement;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.stereotype.Repository;

/**
 * JDBC repository for registered machines and their latest inventory summary.
 */
@Repository
public final class MachineRepository {

    private static final String MACHINE_COLUMNS =
        "id, machine_id, name, address, transport, environment, tags, aliases, "
            + "enabled, description, ssh_user, ssh_port, ssh_key_env, "
            + "manifest_path, registered_via, created_at, updated_at, last_seen_at";

    private final JdbcTemplate jdbc;
    private final JsonCodec json;
    private final RowMapper<MachineRecord> machineMapper;
    private final RowMapper<MachineInventoryRecord> inventoryMapper;
    private final RowMapper<ResourceSnapshotRecord> resourceMapper;
    private final RowMapper<InventorySnapshotRecord> snapshotMapper;

    public MachineRepository(Database database, JsonCodec json) {
        this.jdbc = database.jdbc();
        this.json = json;
        this.machineMapper = (result, rowNum) ->
            new MachineRecord(
                result.getLong("id"),
                result.getString("machine_id"),
                result.getString("name"),
                result.getString("address"),
                result.getString("transport"),
                result.getString("environment"),
                readList(result.getString("tags")),
                readList(result.getString("aliases")),
                result.getBoolean("enabled"),
                result.getString("description"),
                result.getString("ssh_user"),
                nullableInt(result, "ssh_port"),
                result.getString("ssh_key_env"),
                result.getString("manifest_path"),
                result.getString("registered_via"),
                parseInstant(result.getString("created_at")),
                parseInstant(result.getString("updated_at")),
                parseInstant(result.getString("last_seen_at"))
            );
        this.inventoryMapper = (result, rowNum) ->
            new MachineInventoryRecord(
                result.getString("machine_id"),
                result.getInt("schema_version"),
                result.getString("generated_at"),
                result.getBoolean("ok"),
                readMap(result.getString("counts")),
                readMap(result.getString("policy_categories")),
                result.getString("policy"),
                result.getInt("policy_rule_count"),
                readMap(result.getString("report")),
                result.getString("uploaded_by"),
                parseInstant(result.getString("received_at"))
            );
        this.resourceMapper = (result, rowNum) ->
            new ResourceSnapshotRecord(
                result.getLong("id"),
                result.getString("machine_id"),
                parseInstant(result.getString("collected_at")),
                parseInstant(result.getString("received_at")),
                result.getString("source"),
                result.getString("collected_by"),
                result.getString("hostname"),
                result.getString("os"),
                result.getString("kernel"),
                nullableDouble(result, "cpu_usage_percent"),
                nullableInt(result, "cpu_cores"),
                nullableDouble(result, "cpu_load_1"),
                nullableDouble(result, "cpu_load_5"),
                nullableDouble(result, "cpu_load_15"),
                nullableLong(result, "memory_total_bytes"),
                nullableLong(result, "memory_used_bytes"),
                nullableDouble(result, "memory_usage_percent"),
                nullableLong(result, "swap_total_bytes"),
                nullableLong(result, "swap_used_bytes"),
                nullableLong(result, "disk_total_bytes"),
                nullableLong(result, "disk_used_bytes"),
                nullableDouble(result, "disk_usage_percent"),
                result.getInt("gpu_count"),
                nullableDouble(result, "gpu_avg_utilization_percent"),
                nullableDouble(result, "gpu_avg_memory_usage_percent"),
                nullableLong(result, "network_rx_bytes"),
                nullableLong(result, "network_tx_bytes"),
                nullableDouble(result, "uptime_seconds"),
                readMap(result.getString("metrics")),
                parseInstant(result.getString("created_at"))
            );
        this.snapshotMapper = (result, rowNum) ->
            new InventorySnapshotRecord(
                result.getLong("id"),
                result.getString("machine_id"),
                result.getString("generated_at"),
                result.getBoolean("ok"),
                readMap(result.getString("counts")),
                readMap(result.getString("policy_categories")),
                result.getString("uploaded_by"),
                parseInstant(result.getString("received_at")),
                readMap(result.getString("report")),
                result.getString("report_sha256")
            );
    }

    public Optional<MachineRecord> findById(String machineId) {
        return jdbc
            .query(
                "SELECT " + MACHINE_COLUMNS
                    + " FROM machines WHERE machine_id = ?",
                machineMapper,
                machineId
            )
            .stream()
            .findFirst();
    }

    public List<MachineRecord> listAll() {
        return jdbc.query(
            "SELECT " + MACHINE_COLUMNS
                + " FROM machines ORDER BY machine_id ASC",
            machineMapper
        );
    }

    public long insertMachine(MachineRecord machine) {
        var sql =
            "INSERT INTO machines (machine_id, name, address, transport, "
                + "environment, tags, aliases, enabled, description, ssh_user, "
                + "ssh_port, ssh_key_env, manifest_path, registered_via, "
                + "created_at, updated_at, last_seen_at) "
                + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
        var keyHolder = new GeneratedKeyHolder();
        jdbc.update(connection -> {
            PreparedStatement statement = connection.prepareStatement(
                sql,
                Statement.RETURN_GENERATED_KEYS
            );
            statement.setString(1, machine.machineId());
            statement.setString(2, machine.name());
            statement.setString(3, machine.address());
            statement.setString(4, machine.transport());
            statement.setString(5, machine.environment());
            statement.setString(6, json.write(machine.tags()));
            statement.setString(7, json.write(machine.aliases()));
            statement.setBoolean(8, machine.enabled());
            statement.setString(9, machine.description());
            statement.setString(10, machine.sshUser());
            if (machine.sshPort() == null) {
                statement.setNull(11, java.sql.Types.INTEGER);
            } else {
                statement.setInt(11, machine.sshPort());
            }
            statement.setString(12, machine.sshKeyEnv());
            statement.setString(13, machine.manifestPath());
            statement.setString(14, machine.registeredVia());
            statement.setString(15, formatInstant(machine.createdAt()));
            statement.setString(16, formatInstant(machine.updatedAt()));
            statement.setString(
                17,
                machine.lastSeenAt() == null
                    ? null
                    : formatInstant(machine.lastSeenAt())
            );
            return statement;
        }, keyHolder);
        return keyHolder.getKey().longValue();
    }

    public void updateMachine(MachineRecord machine) {
        jdbc.update(
            "UPDATE machines SET name = ?, address = ?, transport = ?, "
                + "environment = ?, tags = ?, aliases = ?, enabled = ?, "
                + "description = ?, ssh_user = ?, ssh_port = ?, "
                + "ssh_key_env = ?, manifest_path = ?, registered_via = ?, "
                + "updated_at = ?, last_seen_at = ? WHERE machine_id = ?",
            machine.name(),
            machine.address(),
            machine.transport(),
            machine.environment(),
            json.write(machine.tags()),
            json.write(machine.aliases()),
            machine.enabled(),
            machine.description(),
            machine.sshUser(),
            machine.sshPort(),
            machine.sshKeyEnv(),
            machine.manifestPath(),
            machine.registeredVia(),
            formatInstant(machine.updatedAt()),
            machine.lastSeenAt() == null
                ? null
                : formatInstant(machine.lastSeenAt()),
            machine.machineId()
        );
    }

    public void updateHeartbeat(String machineId, Instant now) {
        jdbc.update(
            "UPDATE machines SET last_seen_at = ? WHERE machine_id = ?",
            formatInstant(now),
            machineId
        );
    }

    public Optional<MachineInventoryRecord> findInventory(String machineId) {
        return jdbc
            .query(
                "SELECT machine_id, schema_version, generated_at, ok, counts, "
                    + "policy_categories, policy, policy_rule_count, report, "
                    + "uploaded_by, received_at FROM machine_inventories "
                    + "WHERE machine_id = ?",
                inventoryMapper,
                machineId
            )
            .stream()
            .findFirst();
    }

    public java.util.Map<String, MachineInventoryRecord> listInventories() {
        var map = new java.util.LinkedHashMap<String, MachineInventoryRecord>();
        for (var record : jdbc.query(
            "SELECT machine_id, schema_version, generated_at, ok, counts, "
                + "policy_categories, policy, policy_rule_count, report, "
                + "uploaded_by, received_at FROM machine_inventories",
            inventoryMapper
        )) {
            map.put(record.machineId(), record);
        }
        return map;
    }

    private static final String RESOURCE_COLUMNS =
        "id, machine_id, collected_at, received_at, source, collected_by, "
            + "hostname, os, kernel, cpu_usage_percent, cpu_cores, cpu_load_1, "
            + "cpu_load_5, cpu_load_15, memory_total_bytes, memory_used_bytes, "
            + "memory_usage_percent, swap_total_bytes, swap_used_bytes, "
            + "disk_total_bytes, disk_used_bytes, disk_usage_percent, "
            + "gpu_count, gpu_avg_utilization_percent, "
            + "gpu_avg_memory_usage_percent, network_rx_bytes, "
            + "network_tx_bytes, uptime_seconds, metrics, created_at";

    public Optional<ResourceSnapshotRecord> findResource(
        String machineId,
        Instant collectedAt
    ) {
        return jdbc
            .query(
                "SELECT " + RESOURCE_COLUMNS
                    + " FROM machine_resource_snapshots "
                    + "WHERE machine_id = ? AND collected_at = ?",
                resourceMapper,
                machineId,
                formatInstant(collectedAt)
            )
            .stream()
            .findFirst();
    }

    public long insertResource(ResourceSnapshotRecord snapshot) {
        var sql =
            "INSERT INTO machine_resource_snapshots (machine_id, collected_at, "
                + "received_at, source, collected_by, hostname, os, kernel, "
                + "cpu_usage_percent, cpu_cores, cpu_load_1, cpu_load_5, "
                + "cpu_load_15, memory_total_bytes, memory_used_bytes, "
                + "memory_usage_percent, swap_total_bytes, swap_used_bytes, "
                + "disk_total_bytes, disk_used_bytes, disk_usage_percent, "
                + "gpu_count, gpu_avg_utilization_percent, "
                + "gpu_avg_memory_usage_percent, network_rx_bytes, "
                + "network_tx_bytes, uptime_seconds, metrics, created_at) "
                + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, "
                + "?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
        var keyHolder = new GeneratedKeyHolder();
        jdbc.update(connection -> {
            PreparedStatement statement = connection.prepareStatement(
                sql,
                Statement.RETURN_GENERATED_KEYS
            );
            int index = 1;
            statement.setString(index++, snapshot.machineId());
            statement.setString(index++, formatInstant(snapshot.collectedAt()));
            statement.setString(index++, formatInstant(snapshot.receivedAt()));
            statement.setString(index++, snapshot.source());
            statement.setString(index++, snapshot.collectedBy());
            statement.setString(index++, snapshot.hostname());
            statement.setString(index++, snapshot.os());
            statement.setString(index++, snapshot.kernel());
            setDouble(statement, index++, snapshot.cpuUsagePercent());
            setInt(statement, index++, snapshot.cpuCores());
            setDouble(statement, index++, snapshot.cpuLoad1());
            setDouble(statement, index++, snapshot.cpuLoad5());
            setDouble(statement, index++, snapshot.cpuLoad15());
            setLong(statement, index++, snapshot.memoryTotalBytes());
            setLong(statement, index++, snapshot.memoryUsedBytes());
            setDouble(statement, index++, snapshot.memoryUsagePercent());
            setLong(statement, index++, snapshot.swapTotalBytes());
            setLong(statement, index++, snapshot.swapUsedBytes());
            setLong(statement, index++, snapshot.diskTotalBytes());
            setLong(statement, index++, snapshot.diskUsedBytes());
            setDouble(statement, index++, snapshot.diskUsagePercent());
            statement.setInt(index++, snapshot.gpuCount());
            setDouble(statement, index++, snapshot.gpuAvgUtilizationPercent());
            setDouble(statement, index++, snapshot.gpuAvgMemoryUsagePercent());
            setLong(statement, index++, snapshot.networkRxBytes());
            setLong(statement, index++, snapshot.networkTxBytes());
            setDouble(statement, index++, snapshot.uptimeSeconds());
            statement.setString(
                index++,
                json.write(snapshot.metrics() == null ? Map.of() : snapshot.metrics())
            );
            statement.setString(index++, formatInstant(snapshot.createdAt()));
            return statement;
        }, keyHolder);
        return keyHolder.getKey().longValue();
    }

    public void updateResource(ResourceSnapshotRecord snapshot) {
        jdbc.update(
            "UPDATE machine_resource_snapshots SET collected_at = ?, "
                + "received_at = ?, source = ?, collected_by = ?, hostname = ?, "
                + "os = ?, kernel = ?, cpu_usage_percent = ?, cpu_cores = ?, "
                + "cpu_load_1 = ?, cpu_load_5 = ?, cpu_load_15 = ?, "
                + "memory_total_bytes = ?, memory_used_bytes = ?, "
                + "memory_usage_percent = ?, swap_total_bytes = ?, "
                + "swap_used_bytes = ?, disk_total_bytes = ?, "
                + "disk_used_bytes = ?, disk_usage_percent = ?, gpu_count = ?, "
                + "gpu_avg_utilization_percent = ?, "
                + "gpu_avg_memory_usage_percent = ?, network_rx_bytes = ?, "
                + "network_tx_bytes = ?, uptime_seconds = ?, metrics = ? "
                + "WHERE id = ?",
            formatInstant(snapshot.collectedAt()),
            formatInstant(snapshot.receivedAt()),
            snapshot.source(),
            snapshot.collectedBy(),
            snapshot.hostname(),
            snapshot.os(),
            snapshot.kernel(),
            snapshot.cpuUsagePercent(),
            snapshot.cpuCores(),
            snapshot.cpuLoad1(),
            snapshot.cpuLoad5(),
            snapshot.cpuLoad15(),
            snapshot.memoryTotalBytes(),
            snapshot.memoryUsedBytes(),
            snapshot.memoryUsagePercent(),
            snapshot.swapTotalBytes(),
            snapshot.swapUsedBytes(),
            snapshot.diskTotalBytes(),
            snapshot.diskUsedBytes(),
            snapshot.diskUsagePercent(),
            snapshot.gpuCount(),
            snapshot.gpuAvgUtilizationPercent(),
            snapshot.gpuAvgMemoryUsagePercent(),
            snapshot.networkRxBytes(),
            snapshot.networkTxBytes(),
            snapshot.uptimeSeconds(),
            json.write(snapshot.metrics() == null ? Map.of() : snapshot.metrics()),
            snapshot.id()
        );
    }

    public long countResources(String machineId) {
        Long count = jdbc.queryForObject(
            "SELECT COUNT(*) FROM machine_resource_snapshots WHERE machine_id = ?",
            Long.class,
            machineId
        );
        return count == null ? 0 : count;
    }

    public List<ResourceSnapshotRecord> listResources(
        String machineId,
        int limit,
        int offset
    ) {
        return jdbc.query(
            "SELECT " + RESOURCE_COLUMNS
                + " FROM machine_resource_snapshots WHERE machine_id = ? "
                + "ORDER BY collected_at DESC, id DESC LIMIT ? OFFSET ?",
            resourceMapper,
            machineId,
            limit,
            offset
        );
    }

    public List<ResourceSnapshotRecord> latestResourcePair(String machineId) {
        return jdbc.query(
            "SELECT " + RESOURCE_COLUMNS
                + " FROM machine_resource_snapshots WHERE machine_id = ? "
                + "ORDER BY collected_at DESC, id DESC LIMIT 2",
            resourceMapper,
            machineId
        );
    }

    public List<Long> resourceIdsBeyondRetention(
        String machineId,
        int retention
    ) {
        return jdbc.query(
            "SELECT id FROM machine_resource_snapshots WHERE machine_id = ? "
                + "ORDER BY collected_at DESC, id DESC LIMIT -1 OFFSET ?",
            (result, rowNum) -> result.getLong("id"),
            machineId,
            retention
        );
    }

    public void deleteResources(List<Long> ids) {
        for (var id : ids) {
            jdbc.update(
                "DELETE FROM machine_resource_snapshots WHERE id = ?",
                id
            );
        }
    }

    // ------------------------------------------------------------------ inventory

    public void upsertInventory(
        String machineId,
        String generatedAt,
        boolean ok,
        Map<String, Object> counts,
        Map<String, Object> policyCategories,
        String policy,
        int policyRuleCount,
        Map<String, Object> report,
        String uploadedBy,
        Instant now
    ) {
        int updated = jdbc.update(
            "UPDATE machine_inventories SET schema_version = 1, "
                + "generated_at = ?, ok = ?, counts = ?, "
                + "policy_categories = ?, policy = ?, policy_rule_count = ?, "
                + "report = ?, uploaded_by = ?, uploaded_at = ?, "
                + "received_at = ? WHERE machine_id = ?",
            generatedAt,
            ok,
            json.write(counts == null ? Map.of() : counts),
            json.write(policyCategories == null ? Map.of() : policyCategories),
            policy,
            policyRuleCount,
            json.write(report == null ? Map.of() : report),
            uploadedBy,
            formatInstant(now),
            formatInstant(now),
            machineId
        );
        if (updated == 0) {
            jdbc.update(
                "INSERT INTO machine_inventories (machine_id, schema_version, "
                    + "generated_at, ok, counts, policy_categories, policy, "
                    + "policy_rule_count, report, uploaded_by, uploaded_at, "
                    + "received_at) VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                machineId,
                generatedAt,
                ok,
                json.write(counts == null ? Map.of() : counts),
                json.write(policyCategories == null ? Map.of() : policyCategories),
                policy,
                policyRuleCount,
                json.write(report == null ? Map.of() : report),
                uploadedBy,
                formatInstant(now),
                formatInstant(now)
            );
        }
    }

    public long insertInventorySnapshot(InventorySnapshotRecord snapshot) {
        var sql =
            "INSERT INTO machine_inventory_snapshots (machine_id, generated_at, "
                + "ok, counts, policy_categories, uploaded_by, received_at, "
                + "report, report_sha256) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)";
        var keyHolder = new GeneratedKeyHolder();
        jdbc.update(connection -> {
            PreparedStatement statement = connection.prepareStatement(
                sql,
                Statement.RETURN_GENERATED_KEYS
            );
            statement.setString(1, snapshot.machineId());
            statement.setString(2, snapshot.generatedAt());
            statement.setBoolean(3, snapshot.ok());
            statement.setString(
                4,
                json.write(snapshot.counts() == null ? Map.of() : snapshot.counts())
            );
            statement.setString(
                5,
                json.write(
                    snapshot.policyCategories() == null
                        ? Map.of()
                        : snapshot.policyCategories()
                )
            );
            statement.setString(6, snapshot.uploadedBy());
            statement.setString(7, formatInstant(snapshot.receivedAt()));
            statement.setString(
                8,
                json.write(snapshot.report() == null ? Map.of() : snapshot.report())
            );
            statement.setString(9, snapshot.reportSha256());
            return statement;
        }, keyHolder);
        return keyHolder.getKey().longValue();
    }

    public Optional<InventorySnapshotRecord> findInventorySnapshot(
        String machineId,
        long snapshotId
    ) {
        return jdbc
            .query(
                "SELECT id, machine_id, generated_at, ok, counts, "
                    + "policy_categories, uploaded_by, received_at, report, "
                    + "report_sha256 FROM machine_inventory_snapshots "
                    + "WHERE machine_id = ? AND id = ?",
                snapshotMapper,
                machineId,
                snapshotId
            )
            .stream()
            .findFirst();
    }

    public long countInventorySnapshots(String machineId) {
        Long count = jdbc.queryForObject(
            "SELECT COUNT(*) FROM machine_inventory_snapshots WHERE machine_id = ?",
            Long.class,
            machineId
        );
        return count == null ? 0 : count;
    }

    public List<InventorySnapshotRecord> listInventorySnapshots(
        String machineId,
        int limit,
        int offset
    ) {
        return jdbc.query(
            "SELECT id, machine_id, generated_at, ok, counts, "
                + "policy_categories, uploaded_by, received_at, report, "
                + "report_sha256 FROM machine_inventory_snapshots "
                + "WHERE machine_id = ? ORDER BY received_at DESC, id DESC "
                + "LIMIT ? OFFSET ?",
            snapshotMapper,
            machineId,
            limit,
            offset
        );
    }

    public List<Long> inventorySnapshotIdsBeyondRetention(
        String machineId,
        int retention
    ) {
        return jdbc.query(
            "SELECT id FROM machine_inventory_snapshots WHERE machine_id = ? "
                + "ORDER BY received_at DESC, id DESC LIMIT -1 OFFSET ?",
            (result, rowNum) -> result.getLong("id"),
            machineId,
            retention
        );
    }

    public void deleteInventorySnapshots(List<Long> ids) {
        for (var id : ids) {
            jdbc.update(
                "DELETE FROM machine_inventory_snapshots WHERE id = ?",
                id
            );
        }
    }

    private List<String> readList(String value) {
        if (value == null || value.isBlank()) {
            return List.of();
        }
        var parsed = json.readValue(value);
        if (parsed instanceof List<?> list) {
            return list.stream().map(String::valueOf).toList();
        }
        return List.of();
    }

    private java.util.Map<String, Object> readMap(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        return json.readMap(value);
    }

    private static Instant parseInstant(String value) {
        return Timestamps.parseDatetime(value);
    }

    private static String formatInstant(Instant value) {
        return Timestamps.isoformatZ(value);
    }

    private static Integer nullableInt(
        java.sql.ResultSet result,
        String column
    ) throws java.sql.SQLException {
        int value = result.getInt(column);
        return result.wasNull() ? null : value;
    }

    private static Long nullableLong(
        java.sql.ResultSet result,
        String column
    ) throws java.sql.SQLException {
        long value = result.getLong(column);
        return result.wasNull() ? null : value;
    }

    private static Double nullableDouble(
        java.sql.ResultSet result,
        String column
    ) throws java.sql.SQLException {
        double value = result.getDouble(column);
        return result.wasNull() ? null : value;
    }

    private static void setDouble(
        PreparedStatement statement,
        int index,
        Double value
    ) throws java.sql.SQLException {
        if (value == null) {
            statement.setNull(index, java.sql.Types.DOUBLE);
        } else {
            statement.setDouble(index, value);
        }
    }

    private static void setInt(
        PreparedStatement statement,
        int index,
        Integer value
    ) throws java.sql.SQLException {
        if (value == null) {
            statement.setNull(index, java.sql.Types.INTEGER);
        } else {
            statement.setInt(index, value);
        }
    }

    private static void setLong(
        PreparedStatement statement,
        int index,
        Long value
    ) throws java.sql.SQLException {
        if (value == null) {
            statement.setNull(index, java.sql.Types.BIGINT);
        } else {
            statement.setLong(index, value);
        }
    }
}
