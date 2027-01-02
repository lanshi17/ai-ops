package dev.lanshi.aiops.application.machines;

import dev.lanshi.aiops.contracts.MachineCreate;
import dev.lanshi.aiops.contracts.MachineUpdate;
import dev.lanshi.aiops.contracts.ResourceSnapshotCreate;
import dev.lanshi.aiops.contracts.ResourceGpuDevice;
import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import dev.lanshi.aiops.domain.time.Timestamps;
import dev.lanshi.aiops.application.identity.UserService;
import dev.lanshi.aiops.infrastructure.config.MachineConfigException;
import dev.lanshi.aiops.infrastructure.config.MachineRegistryLoader;
import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.execution.manifest.ScriptManifestException;
import dev.lanshi.aiops.infrastructure.execution.manifest.ScriptManifestLoader;
import dev.lanshi.aiops.infrastructure.execution.registry.ManifestActionCatalog;
import dev.lanshi.aiops.infrastructure.persistence.Database;
import dev.lanshi.aiops.infrastructure.persistence.IdentityRepository;
import dev.lanshi.aiops.infrastructure.persistence.InventorySnapshotRecord;
import dev.lanshi.aiops.infrastructure.persistence.MachineInventoryRecord;
import dev.lanshi.aiops.infrastructure.persistence.MachineRecord;
import dev.lanshi.aiops.infrastructure.persistence.MachineRepository;
import dev.lanshi.aiops.infrastructure.persistence.ResourceSnapshotRecord;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import dev.lanshi.aiops.infrastructure.security.ApprovalParamsHash;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.nio.charset.StandardCharsets;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;
import org.springframework.stereotype.Service;

/**
 * Machine registry, heartbeat and inventory-summary use cases.
 */
@Service
public final class MachineService {

    private static final Pattern MACHINE_ID_RE = Pattern.compile(
        "^[a-z0-9][a-z0-9_.-]{0,63}$"
    );
    private static final Pattern ENVIRONMENT_RE = Pattern.compile(
        "^[a-z0-9][a-z0-9_.-]{0,63}$"
    );
    private static final Pattern HOST_RE = Pattern.compile(
        "^[A-Za-z0-9][A-Za-z0-9_.:-]{0,254}$"
    );
    private static final Pattern TARGET_RE = Pattern.compile(
        "^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,255}$"
    );
    private static final Pattern ENV_NAME_RE = Pattern.compile(
        "^[A-Za-z_][A-Za-z0-9_]*$"
    );
    private static final Set<String> STATUSES = Set.of(
        "online",
        "offline",
        "registered",
        "disabled"
    );

    private final Database database;
    private final MachineRepository repository;
    private final IdentityRepository identityRepository;
    private final Settings settings;
    private final JsonCodec codec;

    public MachineService(
        Database database,
        MachineRepository repository,
        IdentityRepository identityRepository,
        Settings settings,
        JsonCodec codec
    ) {
        this.database = database;
        this.repository = repository;
        this.identityRepository = identityRepository;
        this.settings = settings;
        this.codec = codec;
    }

    // ------------------------------------------------------------------ queries

    public Map<String, Object> listMachines(
        Boolean enabled,
        String transport,
        String environment,
        String tag,
        String q,
        String status,
        List<String> machineIds,
        int limit,
        int offset
    ) {
        var statusFilter = status == null ? "" : status.strip().toLowerCase();
        if (!statusFilter.isEmpty() && !STATUSES.contains(statusFilter)) {
            throw new ApiError(
                ErrorCode.VALIDATION_ERROR,
                "status must be one of online, offline, registered, disabled"
            );
        }
        var query = q == null ? "" : q.strip().toLowerCase();
        if (query.length() > 200) {
            throw new ApiError(
                ErrorCode.VALIDATION_ERROR,
                "q must be at most 200 characters"
            );
        }
        var inventories = repository.listInventories();
        var now = Timestamps.utcNow();
        var items = new ArrayList<Map<String, Object>>();
        for (var machine : repository.listAll()) {
            if (machineIds != null && !machineIds.contains(machine.machineId())) {
                continue;
            }
            if (enabled != null && machine.enabled() != enabled) {
                continue;
            }
            if (transport != null
                && !transport.isEmpty()
                && !transport.equals(machine.transport())) {
                continue;
            }
            if (environment != null
                && !environment.isEmpty()
                && !environment.equals(machine.environment())) {
                continue;
            }
            if (tag != null && !tag.isEmpty() && !machine.tags().contains(tag)) {
                continue;
            }
            if (!statusFilter.isEmpty()
                && !statusFilter.equals(machineStatus(machine, now))) {
                continue;
            }
            if (!query.isEmpty()) {
                var parts = new ArrayList<String>();
                parts.add(machine.machineId());
                parts.add(machine.name());
                parts.add(machine.address());
                parts.add(machine.environment());
                parts.addAll(machine.tags());
                parts.addAll(machine.aliases());
                var haystack = String.join(
                    " ",
                    parts.stream()
                        .filter(part -> part != null && !part.isEmpty())
                        .toList()
                ).toLowerCase();
                if (!haystack.contains(query)) {
                    continue;
                }
            }
            items.add(
                machineToMap(
                    machine,
                    inventories.get(machine.machineId()),
                    now
                )
            );
        }
        int total = items.size();
        int cappedLimit = Math.max(1, Math.min(limit, 200));
        int cappedOffset = Math.max(0, offset);
        int from = Math.min(cappedOffset, total);
        int to = Math.min(from + cappedLimit, total);
        var page = List.copyOf(items.subList(from, to));
        var result = new LinkedHashMap<String, Object>();
        result.put("items", page);
        result.put("machines", page);
        result.put("total", total);
        result.put("limit", cappedLimit);
        result.put("offset", cappedOffset);
        return result;
    }

    public Map<String, Object> getMachine(String machineId) {
        var machine = findMachine(machineId);
        var machineMap = machineMap(machine);
        var result = new LinkedHashMap<>(machineMap);
        result.put("machine", machineMap);
        return result;
    }

    // ------------------------------------------------------------------ create / update

    public Map<String, Object> createMachine(
        MachineCreate payload,
        String actor,
        String actorRole,
        String requestId
    ) {
        return database.inTransaction(() -> {
            var machineId = payload.machineId();
            if (!MACHINE_ID_RE.matcher(machineId).matches()) {
                throw new ApiError(
                    ErrorCode.VALIDATION_ERROR,
                    "machine_id must match " + MACHINE_ID_RE.pattern()
                );
            }
            if (!Set.of("local", "ssh").contains(payload.transport())) {
                throw new ApiError(
                    ErrorCode.VALIDATION_ERROR,
                    "transport must be local or ssh"
                );
            }
            var cleanName = cleanText(
                payload.name() == null || payload.name().isEmpty()
                    ? machineId
                    : payload.name(),
                "name",
                128
            );
            var defaultAddress = payload.address() == null
                || payload.address().isEmpty()
                ? ("local".equals(payload.transport()) ? "localhost" : "")
                : payload.address();
            var cleanAddress = cleanText(defaultAddress, "address", 255);
            if (!HOST_RE.matcher(cleanAddress).matches()) {
                throw new ApiError(
                    ErrorCode.VALIDATION_ERROR,
                    "address is not a valid host"
                );
            }
            var rawEnvironment = payload.environment() == null
                || payload.environment().isEmpty()
                ? "production"
                : payload.environment();
            var cleanEnvironment = cleanText(
                rawEnvironment,
                "environment",
                64
            );
            if (!ENVIRONMENT_RE.matcher(cleanEnvironment).matches()) {
                throw new ApiError(
                    ErrorCode.VALIDATION_ERROR,
                    "environment must match ^[a-z0-9][a-z0-9_.-]{0,63}$"
                );
            }
            var cleanTags = stringList(payload.tags(), "tags");
            var cleanAliases = stringList(payload.aliases(), "aliases");
            for (var alias : cleanAliases) {
                if (!TARGET_RE.matcher(alias).matches()) {
                    throw new ApiError(
                        ErrorCode.VALIDATION_ERROR,
                        "invalid alias: " + alias
                    );
                }
            }
            var cleanDescription = payload.description() == null
                ? null
                : cleanText(payload.description(), "description", 2000);
            var cleanSshUser = payload.sshUser() == null
                ? null
                : cleanText(payload.sshUser(), "ssh_user", 128);
            int sshPort = payload.sshPort() == null ? 22 : payload.sshPort();
            if (sshPort < 1 || sshPort > 65535) {
                throw new ApiError(
                    ErrorCode.VALIDATION_ERROR,
                    "ssh_port must be between 1 and 65535"
                );
            }
            if (payload.sshKeyEnv() != null
                && !ENV_NAME_RE.matcher(payload.sshKeyEnv()).matches()) {
                throw new ApiError(
                    ErrorCode.VALIDATION_ERROR,
                    "ssh_key_env must be an environment variable name"
                );
            }
            var cleanManifest = payload.manifestPath() == null
                ? null
                : cleanText(payload.manifestPath(), "manifest_path", 1024);
            var now = Timestamps.utcNow();
            var candidate = new MachineRecord(
                0,
                machineId,
                cleanName,
                cleanAddress,
                payload.transport(),
                cleanEnvironment,
                cleanTags,
                cleanAliases,
                Boolean.TRUE.equals(payload.enabled()),
                cleanDescription,
                cleanSshUser,
                sshPort,
                payload.sshKeyEnv(),
                cleanManifest,
                "api",
                now,
                now,
                null
            );
            checkIdentifierConflicts(candidate, null);
            repository.insertMachine(candidate);
            var inserted = findMachine(machineId);
            long eventId = identityRepository.insertPlatformAuditEvent(
                actor,
                actorRole,
                "machine_registered",
                "machine",
                machineId,
                mapOf(
                    "name",
                    inserted.name(),
                    "address",
                    inserted.address(),
                    "transport",
                    inserted.transport(),
                    "environment",
                    inserted.environment()
                ),
                requestId,
                now
            );
            var machineMap = machineMap(inserted);
            var result = new LinkedHashMap<>(machineMap);
            result.put("machine", machineMap);
            result.put("audit_event_id", eventId);
            result.put("idempotent", false);
            return result;
        });
    }

    public Map<String, Object> updateMachine(
        String machineId,
        MachineUpdate payload,
        String actor,
        String actorRole,
        String requestId
    ) {
        return database.inTransaction(() -> {
            var machine = findMachine(machineId);
            var changes = new LinkedHashMap<String, Object>();
            var name = machine.name();
            if (payload.name() != null) {
                var clean = cleanText(payload.name(), "name", 128);
                if (!clean.equals(name)) {
                    changes.put("name", mapOf("from", name, "to", clean));
                    name = clean;
                }
            }
            var description = machine.description();
            if (payload.description() != null) {
                var clean = cleanText(
                    payload.description(),
                    "description",
                    2000
                );
                if (!java.util.Objects.equals(clean, description)) {
                    changes.put(
                        "description",
                        mapOf("from", description, "to", clean)
                    );
                    description = clean;
                }
            }
            boolean enabled = machine.enabled();
            if (payload.enabled() != null
                && payload.enabled() != enabled) {
                changes.put(
                    "enabled",
                    mapOf("from", enabled, "to", payload.enabled())
                );
                enabled = payload.enabled();
            }
            var environment = machine.environment();
            if (payload.environment() != null) {
                var clean = cleanText(
                    payload.environment(),
                    "environment",
                    64
                );
                if (!ENVIRONMENT_RE.matcher(clean).matches()) {
                    throw new ApiError(
                        ErrorCode.VALIDATION_ERROR,
                        "environment must match ^[a-z0-9][a-z0-9_.-]{0,63}$"
                    );
                }
                if (!clean.equals(environment)) {
                    changes.put(
                        "environment",
                        mapOf("from", environment, "to", clean)
                    );
                    environment = clean;
                }
            }
            var tags = machine.tags();
            if (payload.tags() != null) {
                var clean = stringList(payload.tags(), "tags");
                if (!clean.equals(tags)) {
                    changes.put(
                        "tags",
                        mapOf("from", List.copyOf(tags), "to", clean)
                    );
                    tags = clean;
                }
            }
            var aliases = machine.aliases();
            if (payload.aliases() != null) {
                var clean = stringList(payload.aliases(), "aliases");
                for (var alias : clean) {
                    if (!TARGET_RE.matcher(alias).matches()) {
                        throw new ApiError(
                            ErrorCode.VALIDATION_ERROR,
                            "invalid alias: " + alias
                        );
                    }
                }
                if (!clean.equals(aliases)) {
                    changes.put(
                        "aliases",
                        mapOf("from", List.copyOf(aliases), "to", clean)
                    );
                    aliases = clean;
                }
            }
            var address = machine.address();
            if (payload.address() != null) {
                var clean = cleanText(payload.address(), "address", 255);
                if (!HOST_RE.matcher(clean).matches()) {
                    throw new ApiError(
                        ErrorCode.VALIDATION_ERROR,
                        "address is not a valid host"
                    );
                }
                if (!clean.equals(address)) {
                    changes.put(
                        "address",
                        mapOf("from", address, "to", clean)
                    );
                    address = clean;
                }
            }
            var transport = machine.transport();
            if (payload.transport() != null) {
                if (!Set.of("local", "ssh").contains(payload.transport())) {
                    throw new ApiError(
                        ErrorCode.VALIDATION_ERROR,
                        "transport must be local or ssh"
                    );
                }
                if (!payload.transport().equals(transport)) {
                    changes.put(
                        "transport",
                        mapOf("from", transport, "to", payload.transport())
                    );
                    transport = payload.transport();
                }
            }
            var sshUser = machine.sshUser();
            if (payload.sshUser() != null) {
                var clean = cleanText(payload.sshUser(), "ssh_user", 128);
                if (!java.util.Objects.equals(clean, sshUser)) {
                    changes.put(
                        "ssh_user",
                        mapOf("from", sshUser, "to", clean)
                    );
                    sshUser = clean;
                }
            }
            var sshPort = machine.sshPort();
            if (payload.sshPort() != null) {
                if (payload.sshPort() < 1 || payload.sshPort() > 65535) {
                    throw new ApiError(
                        ErrorCode.VALIDATION_ERROR,
                        "ssh_port must be between 1 and 65535"
                    );
                }
                if (!payload.sshPort().equals(sshPort)) {
                    changes.put(
                        "ssh_port",
                        mapOf("from", sshPort, "to", payload.sshPort())
                    );
                    sshPort = payload.sshPort();
                }
            }
            var sshKeyEnv = machine.sshKeyEnv();
            if (payload.sshKeyEnv() != null) {
                if (!ENV_NAME_RE.matcher(payload.sshKeyEnv()).matches()) {
                    throw new ApiError(
                        ErrorCode.VALIDATION_ERROR,
                        "ssh_key_env must be an environment variable name"
                    );
                }
                if (!payload.sshKeyEnv().equals(sshKeyEnv)) {
                    changes.put(
                        "ssh_key_env",
                        mapOf("from", sshKeyEnv, "to", payload.sshKeyEnv())
                    );
                    sshKeyEnv = payload.sshKeyEnv();
                }
            }
            var manifestPath = machine.manifestPath();
            if (payload.manifestPath() != null) {
                var clean = cleanText(
                    payload.manifestPath(),
                    "manifest_path",
                    1024
                );
                if (!java.util.Objects.equals(clean, manifestPath)) {
                    changes.put(
                        "manifest_path",
                        mapOf("from", manifestPath, "to", clean)
                    );
                    manifestPath = clean;
                }
            }
            var candidate = new MachineRecord(
                machine.id(),
                machine.machineId(),
                name,
                address,
                transport,
                environment,
                tags,
                aliases,
                enabled,
                description,
                sshUser,
                sshPort,
                sshKeyEnv,
                manifestPath,
                machine.registeredVia(),
                machine.createdAt(),
                machine.updatedAt(),
                machine.lastSeenAt()
            );
            if (changes.isEmpty()) {
                var machineMap = machineMap(machine);
                var result = new LinkedHashMap<>(machineMap);
                result.put("machine", machineMap);
                result.put("idempotent", true);
                return result;
            }
            checkIdentifierConflicts(candidate, machine.machineId());
            var now = Timestamps.utcNow();
            var updated = new MachineRecord(
                candidate.id(),
                candidate.machineId(),
                candidate.name(),
                candidate.address(),
                candidate.transport(),
                candidate.environment(),
                candidate.tags(),
                candidate.aliases(),
                candidate.enabled(),
                candidate.description(),
                candidate.sshUser(),
                candidate.sshPort(),
                candidate.sshKeyEnv(),
                candidate.manifestPath(),
                candidate.registeredVia(),
                candidate.createdAt(),
                now,
                candidate.lastSeenAt()
            );
            repository.updateMachine(updated);
            long eventId = identityRepository.insertPlatformAuditEvent(
                actor,
                actorRole,
                "machine_updated",
                "machine",
                machineId,
                mapOf("changes", changes),
                requestId,
                now
            );
            var machineMap = machineMap(updated);
            var result = new LinkedHashMap<>(machineMap);
            result.put("machine", machineMap);
            result.put("audit_event_id", eventId);
            result.put("idempotent", false);
            return result;
        });
    }

    public Map<String, Object> heartbeat(String machineId) {
        return database.inTransaction(() -> {
            findMachine(machineId);
            var now = Timestamps.utcNow();
            repository.updateHeartbeat(machineId, now);
            var machine = findMachine(machineId);
            var machineMap = machineMap(machine);
            var result = new LinkedHashMap<>(machineMap);
            result.put("machine", machineMap);
            result.put("heartbeat", true);
            return result;
        });
    }

    // ------------------------------------------------------------------ resources

    public Map<String, Object> recordResources(
        String machineId,
        ResourceSnapshotCreate payload,
        String actor,
        String actorRole,
        String requestId
    ) {
        return database.inTransaction(() -> {
            var machine = findMachine(machineId);
            var now = Timestamps.utcNow();
            var devices = payload.gpu().devices();
            Double gpuAvgUtil = null;
            var utilValues = new ArrayList<Double>();
            for (var device : devices) {
                if (device.utilizationPercent() != null) {
                    utilValues.add(device.utilizationPercent());
                }
            }
            if (!utilValues.isEmpty()) {
                double sum = utilValues.stream().mapToDouble(Double::doubleValue).sum();
                gpuAvgUtil = round2(sum / utilValues.size());
            }
            Double gpuAvgMem = null;
            var memRatios = new ArrayList<Double>();
            for (var device : devices) {
                if (
                    device.memoryTotalMb() != null
                        && device.memoryTotalMb() > 0
                        && device.memoryUsedMb() != null
                ) {
                    memRatios.add(
                        device.memoryUsedMb() / device.memoryTotalMb() * 100.0
                    );
                }
            }
            if (!memRatios.isEmpty()) {
                double sum = memRatios.stream().mapToDouble(Double::doubleValue).sum();
                gpuAvgMem = round2(sum / memRatios.size());
            }
            var metrics = codec.toMap(payload);
            var existing = repository.findResource(
                machine.machineId(),
                payload.collectedAt()
            );
            var row = new ResourceSnapshotRecord(
                existing.map(ResourceSnapshotRecord::id).orElse(0L),
                machine.machineId(),
                payload.collectedAt(),
                now,
                payload.source(),
                actor.length() > 128 ? actor.substring(0, 128) : actor,
                payload.hostname(),
                payload.os(),
                payload.kernel(),
                payload.cpu().usagePercent(),
                payload.cpu().cores(),
                payload.cpu().load1(),
                payload.cpu().load5(),
                payload.cpu().load15(),
                payload.memory().totalBytes(),
                payload.memory().usedBytes(),
                payload.memory().usagePercent(),
                payload.memory().swapTotalBytes(),
                payload.memory().swapUsedBytes(),
                payload.disk().totalBytes(),
                payload.disk().usedBytes(),
                payload.disk().usagePercent(),
                payload.gpu().count() == null ? 0 : payload.gpu().count(),
                gpuAvgUtil,
                gpuAvgMem,
                payload.network().rxBytesTotal(),
                payload.network().txBytesTotal(),
                payload.uptimeSeconds(),
                metrics,
                existing.map(ResourceSnapshotRecord::createdAt).orElse(now)
            );
            boolean idempotent = existing.isPresent();
            Long auditEventId = null;
            if (existing.isPresent()) {
                repository.updateResource(row);
            } else {
                long id = repository.insertResource(row);
                row = new ResourceSnapshotRecord(
                    id,
                    row.machineId(),
                    row.collectedAt(),
                    row.receivedAt(),
                    row.source(),
                    row.collectedBy(),
                    row.hostname(),
                    row.os(),
                    row.kernel(),
                    row.cpuUsagePercent(),
                    row.cpuCores(),
                    row.cpuLoad1(),
                    row.cpuLoad5(),
                    row.cpuLoad15(),
                    row.memoryTotalBytes(),
                    row.memoryUsedBytes(),
                    row.memoryUsagePercent(),
                    row.swapTotalBytes(),
                    row.swapUsedBytes(),
                    row.diskTotalBytes(),
                    row.diskUsedBytes(),
                    row.diskUsagePercent(),
                    row.gpuCount(),
                    row.gpuAvgUtilizationPercent(),
                    row.gpuAvgMemoryUsagePercent(),
                    row.networkRxBytes(),
                    row.networkTxBytes(),
                    row.uptimeSeconds(),
                    row.metrics(),
                    row.createdAt()
                );
                auditEventId = identityRepository.insertPlatformAuditEvent(
                    actor,
                    actorRole,
                    "machine_resources_reported",
                    "machine",
                    machine.machineId(),
                    mapOf(
                        "collected_at",
                        Timestamps.isoformatZ(row.collectedAt()),
                        "source",
                        row.source(),
                        "cpu_usage_percent",
                        row.cpuUsagePercent(),
                        "memory_usage_percent",
                        row.memoryUsagePercent(),
                        "disk_usage_percent",
                        row.diskUsagePercent(),
                        "gpu_count",
                        row.gpuCount(),
                        "gpu_avg_utilization_percent",
                        row.gpuAvgUtilizationPercent(),
                        "snapshot_id",
                        row.id()
                    ),
                    requestId,
                    now
                );
            }
            repository.updateHeartbeat(machine.machineId(), now);
            var extraIds = repository.resourceIdsBeyondRetention(
                machine.machineId(),
                2000
            );
            if (!extraIds.isEmpty()) {
                repository.deleteResources(extraIds);
            }
            var pair = repository.latestResourcePair(machine.machineId());
            var latest = pair.isEmpty() ? null : pair.get(0);
            var previous = pair.size() > 1 ? pair.get(1) : null;
            var snapshotMap = resourceSnapshotToMap(row);
            var result = new LinkedHashMap<>(snapshotMap);
            result.put("snapshot", snapshotMap);
            result.put(
                "network_rate",
                resourceNetworkRate(latest, previous)
            );
            result.put("idempotent", idempotent);
            result.put("audit_event_id", auditEventId);
            return result;
        });
    }

    public Map<String, Object> getResources(
        String machineId,
        int limit,
        int offset
    ) {
        var machine = findMachine(machineId);
        long total = repository.countResources(machine.machineId());
        int cappedLimit = Math.max(1, Math.min(limit, 200));
        int cappedOffset = Math.max(0, offset);
        var rows = repository.listResources(
            machine.machineId(),
            cappedLimit,
            cappedOffset
        );
        var pair = repository.latestResourcePair(machine.machineId());
        var latest = pair.isEmpty() ? null : pair.get(0);
        var previous = pair.size() > 1 ? pair.get(1) : null;
        var items = rows.stream()
            .map(MachineService::resourceSnapshotToMap)
            .toList();
        Map<String, Object> latestMap = null;
        if (latest != null) {
            latestMap = new LinkedHashMap<>(resourceSnapshotToMap(latest));
            latestMap.put(
                "network_rate",
                resourceNetworkRate(latest, previous)
            );
        }
        var result = new LinkedHashMap<String, Object>();
        result.put("machine_id", machine.machineId());
        result.put("available", latest != null);
        result.put("latest", latestMap);
        result.put(
            "network_rate",
            resourceNetworkRate(latest, previous)
        );
        result.put("items", items);
        result.put("snapshots", items);
        result.put("total", total);
        result.put("limit", cappedLimit);
        result.put("offset", cappedOffset);
        return result;
    }

    // ------------------------------------------------------------------ inventory

    public Map<String, Object> recordInventory(
        String machineId,
        Object payload,
        String actor,
        String actorRole,
        String requestId,
        int maxBytes
    ) {
        return database.inTransaction(() -> {
            var machine = findMachine(machineId);
            var report = InventoryReportValidator.validate(
                payload,
                machine.machineId(),
                maxBytes,
                codec
            );
            var now = Timestamps.utcNow();
            var existing = repository.findInventory(machine.machineId());
            Map<String, Object> previousReport =
                existing.isPresent() && existing.get().report() != null
                    ? existing.get().report()
                    : null;
            var changes = InventoryDiff.compute(previousReport, report);
            boolean ok = Boolean.TRUE.equals(report.get("ok"));
            var counts = castMapOrEmpty(report.get("counts"));
            var policyCategories = castMapOrEmpty(
                report.get("policy_categories")
            );
            var generatedAt = report.get("generated_at") instanceof String
                ? (String) report.get("generated_at")
                : null;
            var policy = report.get("policy") instanceof String
                ? (String) report.get("policy")
                : null;
            int policyRuleCount = report.get("policy_rule_count") instanceof Number
                ? ((Number) report.get("policy_rule_count")).intValue()
                : 0;
            repository.upsertInventory(
                machine.machineId(),
                generatedAt,
                ok,
                counts,
                policyCategories,
                policy,
                policyRuleCount,
                report,
                actor,
                now
            );
            var reportSha256 = sha256Hex(
                ApprovalParamsHash.canonicalJson(report)
            );
            long snapshotId = repository.insertInventorySnapshot(
                new InventorySnapshotRecord(
                    0,
                    machine.machineId(),
                    generatedAt,
                    ok,
                    counts,
                    policyCategories,
                    actor,
                    now,
                    report,
                    reportSha256
                )
            );
            var runtimeBindings = report.get("runtime_bindings") instanceof Map<?, ?> raw
                ? castMap(raw)
                : null;
            var secretScan = report.get("secret_scan") instanceof Map<?, ?> raw
                ? castMap(raw)
                : null;
            long auditEventId = identityRepository.insertPlatformAuditEvent(
                actor,
                actorRole,
                "machine_inventory_reported",
                "machine",
                machine.machineId(),
                mapOf(
                    "ok",
                    ok,
                    "inventory_ok",
                    report.get("inventory_ok"),
                    "counts",
                    counts,
                    "policy_categories",
                    policyCategories,
                    "unreadable_policy_categories",
                    report.getOrDefault(
                        "unreadable_policy_categories",
                        Map.of()
                    ),
                    "unreadable_count",
                    listSize(report.get("unreadable")),
                    "runtime_ok",
                    report.get("runtime_ok"),
                    "runtime_uncovered_count",
                    runtimeBindings == null
                        ? null
                        : listSize(
                            runtimeBindings.get("uncovered_references")
                        ),
                    "masked_scan_ok",
                    report.get("secret_ok"),
                    "masked_findings_count",
                    secretScan == null
                        ? null
                        : secretScan.get("findings_count"),
                    "masked_unreadable_count",
                    secretScan == null
                        ? null
                        : listSize(secretScan.get("unreadable")),
                    "action_catalog_count",
                    listSize(report.get("action_catalog")),
                    "duplicate_groups",
                    counts.get("duplicate_groups"),
                    "unreviewed_duplicate_groups",
                    counts.get("unreviewed_duplicate_groups"),
                    "inventory_changes",
                    changes.get("summary"),
                    "snapshot_id",
                    snapshotId,
                    "generated_at",
                    generatedAt
                ),
                requestId,
                now
            );
            var extraIds = repository.inventorySnapshotIdsBeyondRetention(
                machine.machineId(),
                20
            );
            if (!extraIds.isEmpty()) {
                repository.deleteInventorySnapshots(extraIds);
            }
            repository.updateHeartbeat(machine.machineId(), now);
            var updatedMachine = findMachine(machine.machineId());
            var inventory = repository
                .findInventory(machine.machineId())
                .orElse(null);
            var machineDict = machineMap(updatedMachine);
            var result = new LinkedHashMap<>(machineDict);
            result.put("machine", machineDict);
            result.put("inventory", report);
            result.put("inventory_summary", inventorySummary(inventory));
            result.put("snapshot_id", snapshotId);
            result.put("inventory_changes", changes);
            result.put("audit_event_id", auditEventId);
            result.put("idempotent", false);
            return result;
        });
    }

    public Map<String, Object> getInventory(String machineId) {
        var machine = findMachine(machineId);
        var inventory = repository
            .findInventory(machine.machineId())
            .orElseThrow(() -> new ApiError(
                ErrorCode.NOT_FOUND,
                "Inventory not found for machine: " + machineId
            ));
        var result = new LinkedHashMap<String, Object>();
        result.put("machine_id", machine.machineId());
        result.put("inventory", inventory.report());
        result.put("summary", inventorySummary(inventory));
        result.put("machine", machineMap(machine));
        return result;
    }

    public Map<String, Object> listInventoryHistory(
        String machineId,
        int limit,
        int offset
    ) {
        var machine = findMachine(machineId);
        int cappedLimit = Math.max(1, Math.min(limit, 500));
        int cappedOffset = Math.max(0, offset);
        var rows = identityRepository.listPlatformAuditEvents(
            null,
            "machine_inventory_reported",
            "machine",
            machine.machineId(),
            null,
            null,
            cappedLimit,
            cappedOffset
        );
        long total = identityRepository.countPlatformAuditEvents(
            null,
            "machine_inventory_reported",
            "machine",
            machine.machineId(),
            null,
            null
        );
        var items = rows.stream()
            .map(UserService::platformEventToDict)
            .toList();
        var result = new LinkedHashMap<String, Object>();
        result.put("machine_id", machine.machineId());
        result.put("items", items);
        result.put("events", items);
        result.put("total", total);
        result.put("limit", cappedLimit);
        result.put("offset", cappedOffset);
        return result;
    }

    public Map<String, Object> listInventorySnapshots(
        String machineId,
        int limit,
        int offset
    ) {
        var machine = findMachine(machineId);
        int cappedLimit = Math.max(1, Math.min(limit, 100));
        int cappedOffset = Math.max(0, offset);
        long total = repository.countInventorySnapshots(machine.machineId());
        var items = repository
            .listInventorySnapshots(
                machine.machineId(),
                cappedLimit,
                cappedOffset
            )
            .stream()
            .map(MachineService::snapshotSummary)
            .toList();
        var result = new LinkedHashMap<String, Object>();
        result.put("machine_id", machine.machineId());
        result.put("items", items);
        result.put("snapshots", items);
        result.put("total", total);
        result.put("limit", cappedLimit);
        result.put("offset", cappedOffset);
        return result;
    }

    public Map<String, Object> getInventorySnapshot(
        String machineId,
        long snapshotId
    ) {
        var machine = findMachine(machineId);
        var snapshot = repository
            .findInventorySnapshot(machine.machineId(), snapshotId)
            .orElseThrow(() -> new ApiError(
                ErrorCode.NOT_FOUND,
                "Inventory snapshot not found: " + machineId + "/" + snapshotId
            ));
        var result = new LinkedHashMap<String, Object>();
        result.put("machine_id", machine.machineId());
        result.put("snapshot", snapshotSummary(snapshot));
        result.put("inventory", snapshot.report());
        return result;
    }

    public Map<String, Object> getInventoryDiff(
        String machineId,
        Long fromSnapshotId,
        Long toSnapshotId
    ) {
        var machine = findMachine(machineId);
        var rows = repository.listInventorySnapshots(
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
            result.put("from_snapshot", null);
            result.put("to_snapshot", snapshotSummary(target));
            result.put("changes", null);
            return result;
        }
        var changes = InventoryDiff.compute(
            previous.report() == null ? Map.of() : previous.report(),
            target.report() == null ? Map.of() : target.report()
        );
        result.put("available", true);
        result.put("from_snapshot_id", previous.id());
        result.put("to_snapshot_id", target.id());
        result.put("from_snapshot", snapshotSummary(previous));
        result.put("to_snapshot", snapshotSummary(target));
        result.put("changes", changes);
        return result;
    }

    public Map<String, Object> listInventoryCollection(
        String machineId,
        String kind,
        int limit,
        int offset
    ) {
        Map<String, List<String>> collections = Map.of(
            "runtime-findings",
            List.of("runtime_bindings", "uncovered_references"),
            "secret-findings",
            List.of("secret_scan", "findings"),
            "secret-unreadable",
            List.of("secret_scan", "unreadable"),
            "unreadable",
            List.of("", "unreadable"),
            "duplicate-groups",
            List.of("", "duplicate_groups")
        );
        if (!collections.containsKey(kind)) {
            throw new ApiError(
                ErrorCode.NOT_FOUND,
                "Inventory collection not found: " + kind
            );
        }
        var machine = findMachine(machineId);
        var inventory = repository
            .findInventory(machine.machineId())
            .orElseThrow(() -> new ApiError(
                ErrorCode.NOT_FOUND,
                "Inventory not found for machine: " + machineId
            ));
        var report = inventory.report() == null
            ? Map.<String, Object>of()
            : inventory.report();
        var mapping = collections.get(kind);
        var parentKey = mapping.get(0);
        var itemKey = mapping.get(1);
        Map<String, Object> container = parentKey.isEmpty()
            ? report
            : report.get(parentKey) instanceof Map<?, ?> raw
                ? castMap(raw)
                : Map.of();
        var rows = container.get(itemKey) instanceof List<?> list
            ? list
            : List.of();
        int total = rows.size();
        int cappedLimit = Math.max(1, Math.min(limit, 500));
        int cappedOffset = Math.max(0, offset);
        int from = Math.min(cappedOffset, total);
        int to = Math.min(from + cappedLimit, total);
        var page = List.copyOf(rows.subList(from, to));
        var sections = inventorySummarySections(report);
        var result = new LinkedHashMap<String, Object>();
        result.put("machine_id", machine.machineId());
        result.put("kind", kind);
        result.put(
            "generated_at",
            report.get("generated_at") != null
                && !String.valueOf(report.get("generated_at")).isEmpty()
                ? report.get("generated_at")
                : inventory.generatedAt()
        );
        result.put("received_at", Timestamps.isoformatZ(inventory.receivedAt()));
        result.put("uploaded_by", inventory.uploadedBy());
        result.put("ok", inventory.ok());
        result.put(
            "inventory_ok",
            report.getOrDefault("inventory_ok", inventory.ok())
        );
        result.put("runtime_ok", report.get("runtime_ok"));
        result.put("secret_ok", report.get("secret_ok"));
        result.put(
            "counts",
            inventory.counts() == null ? Map.of() : inventory.counts()
        );
        result.put("runtime_bindings", sections.get("runtime_bindings"));
        result.put("secret_scan", sections.get("secret_scan"));
        result.put(
            "unreadable_policy_categories",
            report.getOrDefault("unreadable_policy_categories", Map.of())
        );
        result.put("total", total);
        result.put("limit", cappedLimit);
        result.put("offset", cappedOffset);
        result.put("items", page);
        return result;
    }

    public Map<String, Object> listMachineScripts(
        String machineId,
        String status,
        String policyCategory,
        String q,
        int limit,
        int offset,
        boolean includeDetails
    ) {
        var machine = findMachine(machineId);
        var inventory = repository
            .findInventory(machine.machineId())
            .orElseThrow(() -> new ApiError(
                ErrorCode.NOT_FOUND,
                "Inventory not found for machine: " + machineId
            ));
        var report = inventory.report() == null
            ? Map.<String, Object>of()
            : inventory.report();
        var rows = report.get("scripts") instanceof List<?> list ? list : List.of();
        var statusNorm = status == null || status.isBlank()
            ? null
            : status.strip().toLowerCase();
        var categoryNorm = policyCategory == null || policyCategory.isBlank()
            ? null
            : policyCategory.strip();
        var queryNorm = q == null || q.isBlank()
            ? null
            : q.strip().toLowerCase();
        var filtered = new ArrayList<Object>();
        for (var item : rows) {
            if (!(item instanceof Map<?, ?> map)) {
                continue;
            }
            if (
                statusNorm != null
                    && !String.valueOf(
                        map.get("status") == null ? "" : map.get("status")
                    ).toLowerCase().equals(statusNorm)
            ) {
                continue;
            }
            if (
                categoryNorm != null
                    && !categoryNorm.equals(map.get("policy_category"))
            ) {
                continue;
            }
            if (
                queryNorm != null
                    && !String.valueOf(
                        map.get("path") == null ? "" : map.get("path")
                    ).toLowerCase().contains(queryNorm)
            ) {
                continue;
            }
            filtered.add(map);
        }
        int total = filtered.size();
        int cappedLimit = Math.max(1, Math.min(limit, 500));
        int cappedOffset = Math.max(0, offset);
        int from = Math.min(cappedOffset, total);
        int to = Math.min(from + cappedLimit, total);
        var page = List.copyOf(filtered.subList(from, to));
        Object runtime = report.get("runtime_bindings");
        Object secretScan = report.get("secret_scan") instanceof Map<?, ?>
            ? report.get("secret_scan")
            : null;
        Object manifestScripts = report.getOrDefault("manifest_scripts", List.of());
        Object unreadable = report.getOrDefault("unreadable", List.of());
        Object duplicateGroups = report.getOrDefault("duplicate_groups", List.of());
        if (!includeDetails) {
            if (runtime instanceof Map<?, ?> raw) {
                var copy = castMap(raw);
                copy.put("uncovered_references", List.of());
                copy.put("references", List.of());
                runtime = copy;
            }
            if (secretScan instanceof Map<?, ?> raw) {
                var copy = castMap(raw);
                copy.put("findings", List.of());
                copy.put("unreadable", List.of());
                secretScan = copy;
            }
            manifestScripts = List.of();
            unreadable = List.of();
            duplicateGroups = List.of();
        }
        var filters = new LinkedHashMap<String, Object>();
        filters.put("status", status);
        filters.put("policy_category", policyCategory);
        filters.put("q", q);
        var result = new LinkedHashMap<String, Object>();
        result.put("machine_id", machine.machineId());
        result.put(
            "generated_at",
            report.get("generated_at") != null
                && !String.valueOf(report.get("generated_at")).isEmpty()
                ? report.get("generated_at")
                : inventory.generatedAt()
        );
        result.put("received_at", Timestamps.isoformatZ(inventory.receivedAt()));
        result.put("uploaded_by", inventory.uploadedBy());
        result.put("ok", inventory.ok());
        result.put(
            "inventory_ok",
            report.getOrDefault("inventory_ok", inventory.ok())
        );
        result.put("runtime_ok", report.get("runtime_ok"));
        result.put(
            "counts",
            inventory.counts() == null ? Map.of() : inventory.counts()
        );
        result.put(
            "policy_categories",
            inventory.policyCategories() == null
                ? Map.of()
                : inventory.policyCategories()
        );
        result.put("policy", inventory.policy());
        result.put("policy_rule_count", inventory.policyRuleCount());
        result.put("filters", filters);
        result.put("total", total);
        result.put("limit", cappedLimit);
        result.put("offset", cappedOffset);
        result.put("items", page);
        result.put("scripts", page);
        result.put("manifest_scripts", manifestScripts);
        result.put("runtime_bindings", runtime instanceof Map<?, ?> ? runtime : null);
        result.put("secret_ok", report.get("secret_ok"));
        result.put("secret_scan", secretScan);
        result.put("unreadable", unreadable);
        result.put(
            "unreadable_policy_categories",
            report.getOrDefault("unreadable_policy_categories", Map.of())
        );
        result.put("duplicate_groups", duplicateGroups);
        return result;
    }

    public Map<String, Object> listMachineActions(
        String machineId,
        int limit,
        int offset
    ) {
        int cappedLimit = Math.max(1, Math.min(limit, 200));
        int cappedOffset = Math.max(0, offset);
        var machine = findMachine(machineId);
        var inventory = repository.findInventory(machine.machineId()).orElse(null);
        var report = inventory != null && inventory.report() != null
            ? inventory.report()
            : Map.<String, Object>of();
        if (
            report.get("action_catalog") instanceof List<?> uploaded
                && !uploaded.isEmpty()
        ) {
            var actions = new ArrayList<Map<String, Object>>();
            for (var item : uploaded) {
                if (!(item instanceof Map<?, ?> raw)) {
                    continue;
                }
                var metadata = castMap(raw);
                metadata.putIfAbsent("machine_id", machine.machineId());
                actions.add(metadata);
            }
            int total = actions.size();
            int from = Math.min(cappedOffset, total);
            int to = Math.min(from + cappedLimit, total);
            var page = List.copyOf(actions.subList(from, to));
            var result = new LinkedHashMap<String, Object>();
            result.put("machine_id", machine.machineId());
            result.put("transport", machine.transport());
            result.put("enabled", machine.enabled());
            result.put("total", total);
            result.put("limit", cappedLimit);
            result.put("offset", cappedOffset);
            result.put("items", page);
            result.put("actions", page);
            result.put("manifest", report.get("manifest"));
            result.put("catalog_source", "inventory_report");
            return result;
        }
        var manifestText = machine.manifestPath();
        if (
            (manifestText == null || manifestText.isBlank())
                && settings.machineRegistry() != null
                && !settings.machineRegistry().isBlank()
        ) {
            try {
                var machineRegistry = MachineRegistryLoader.load(
                    Path.of(settings.machineRegistry())
                );
                var definition = machineRegistry.findByMachineId(
                    machine.machineId()
                );
                if (
                    definition != null && definition.manifestPath() != null
                ) {
                    manifestText = definition.manifestPath().toString();
                }
            } catch (MachineConfigException | InvalidPathException exception) {
                throw new ApiError(
                    ErrorCode.MACHINE_MANIFEST_UNAVAILABLE,
                    "Machine registry configuration is unavailable"
                );
            }
        }
        if (manifestText == null || manifestText.isBlank()) {
            throw new ApiError(
                ErrorCode.MACHINE_MANIFEST_UNAVAILABLE,
                "Machine has no script manifest registered: " + machineId
            );
        }
        try {
            var loaded = ScriptManifestLoader.load(Path.of(manifestText));
            var definitions = ManifestActionCatalog.build(loaded);
            var actions = new ArrayList<Map<String, Object>>();
            for (var actionName : new TreeSet<>(loaded.scripts().keySet())) {
                var definition = definitions.get(actionName);
                if (definition == null) {
                    continue;
                }
                var metadata = new LinkedHashMap<String, Object>(
                    definition.metadata()
                );
                metadata.put("machine_id", machine.machineId());
                metadata.put(
                    "manifest_reference",
                    loaded.scripts().get(actionName).reference()
                );
                actions.add(metadata);
            }
            int total = actions.size();
            int from = Math.min(cappedOffset, total);
            int to = Math.min(from + cappedLimit, total);
            var page = List.copyOf(actions.subList(from, to));
            var result = new LinkedHashMap<String, Object>();
            result.put("machine_id", machine.machineId());
            result.put("transport", machine.transport());
            result.put("enabled", machine.enabled());
            result.put("total", total);
            result.put("limit", cappedLimit);
            result.put("offset", cappedOffset);
            result.put("items", page);
            result.put("actions", page);
            result.put("manifest", loaded.path().toString());
            result.put("catalog_source", "local_manifest");
            return result;
        } catch (
            ScriptManifestException
                | IllegalArgumentException exception
        ) {
            throw new ApiError(
                ErrorCode.MACHINE_MANIFEST_UNAVAILABLE,
                "Machine script manifest is unavailable ("
                    + exception.getClass().getSimpleName() + ")"
            );
        }
    }

    private static Map<String, Map<String, Object>> inventorySummarySections(
        Map<String, Object> report
    ) {
        Map<String, Object> runtimeSummary = null;
        if (report.get("runtime_bindings") instanceof Map<?, ?> raw) {
            runtimeSummary = castMap(raw);
            runtimeSummary.remove("uncovered_references");
            runtimeSummary.remove("references");
        }
        Map<String, Object> secretSummary = null;
        if (report.get("secret_scan") instanceof Map<?, ?> raw) {
            secretSummary = castMap(raw);
            secretSummary.remove("findings");
            secretSummary.remove("unreadable");
            secretSummary.put(
                "unreadable_count",
                raw.get("unreadable") instanceof List<?> list ? list.size() : 0
            );
        }
        var result = new LinkedHashMap<String, Map<String, Object>>();
        result.put("runtime_bindings", runtimeSummary);
        result.put("secret_scan", secretSummary);
        return result;
    }

    private static Map<String, Object> snapshotSummary(
        InventorySnapshotRecord snapshot
    ) {
        var map = new LinkedHashMap<String, Object>();
        map.put("snapshot_id", snapshot.id());
        map.put("machine_id", snapshot.machineId());
        map.put("generated_at", snapshot.generatedAt());
        map.put("ok", snapshot.ok());
        map.put("counts", snapshot.counts() == null ? Map.of() : snapshot.counts());
        map.put(
            "policy_categories",
            snapshot.policyCategories() == null
                ? Map.of()
                : snapshot.policyCategories()
        );
        map.put("uploaded_by", snapshot.uploadedBy());
        map.put("received_at", Timestamps.isoformatZ(snapshot.receivedAt()));
        map.put("report_sha256", snapshot.reportSha256());
        return map;
    }

    private static Map<String, Object> castMapOrEmpty(Object value) {
        if (value instanceof Map<?, ?> map) {
            return castMap(map);
        }
        return Map.of();
    }

    private static String sha256Hex(String value) {
        try {
            var digest = MessageDigest.getInstance("SHA-256")
                .digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is not available", exception);
        }
    }

    private static Map<String, Object> resourceSnapshotToMap(
        ResourceSnapshotRecord row
    ) {
        var metrics = row.metrics() == null ? Map.<String, Object>of() : row.metrics();
        var diskMetrics = metrics.get("disk") instanceof Map<?, ?> raw
            ? castMap(raw)
            : Map.<String, Object>of();
        var gpuMetrics = metrics.get("gpu") instanceof Map<?, ?> raw
            ? castMap(raw)
            : Map.<String, Object>of();
        var networkMetrics = metrics.get("network") instanceof Map<?, ?> raw
            ? castMap(raw)
            : Map.<String, Object>of();
        var map = new LinkedHashMap<String, Object>();
        map.put("snapshot_id", row.id());
        map.put("machine_id", row.machineId());
        map.put("collected_at", Timestamps.isoformatZ(row.collectedAt()));
        map.put("received_at", Timestamps.isoformatZ(row.receivedAt()));
        map.put("source", row.source());
        map.put("collected_by", row.collectedBy());
        map.put("hostname", row.hostname());
        map.put("os", row.os());
        map.put("kernel", row.kernel());
        map.put(
            "cpu",
            mapOf(
                "usage_percent",
                row.cpuUsagePercent(),
                "cores",
                row.cpuCores(),
                "load_1",
                row.cpuLoad1(),
                "load_5",
                row.cpuLoad5(),
                "load_15",
                row.cpuLoad15()
            )
        );
        map.put(
            "memory",
            mapOf(
                "total_bytes",
                row.memoryTotalBytes(),
                "used_bytes",
                row.memoryUsedBytes(),
                "usage_percent",
                row.memoryUsagePercent(),
                "swap_total_bytes",
                row.swapTotalBytes(),
                "swap_used_bytes",
                row.swapUsedBytes()
            )
        );
        map.put(
            "disk",
            mapOf(
                "mount_point",
                diskMetrics.get("mount_point") != null
                    ? diskMetrics.get("mount_point")
                    : "/",
                "total_bytes",
                row.diskTotalBytes(),
                "used_bytes",
                row.diskUsedBytes(),
                "usage_percent",
                row.diskUsagePercent()
            )
        );
        map.put(
            "gpu",
            mapOf(
                "available",
                Boolean.TRUE.equals(gpuMetrics.get("available")),
                "count",
                row.gpuCount(),
                "avg_utilization_percent",
                row.gpuAvgUtilizationPercent(),
                "avg_memory_usage_percent",
                row.gpuAvgMemoryUsagePercent(),
                "devices",
                gpuMetrics.get("devices") instanceof List<?> list
                    ? list
                    : List.of()
            )
        );
        map.put(
            "network",
            mapOf(
                "rx_bytes_total",
                row.networkRxBytes(),
                "tx_bytes_total",
                row.networkTxBytes(),
                "interfaces",
                networkMetrics.get("interfaces") instanceof List<?> list
                    ? list
                    : List.of()
            )
        );
        map.put("uptime_seconds", row.uptimeSeconds());
        map.put("cpu_usage_percent", row.cpuUsagePercent());
        map.put("memory_usage_percent", row.memoryUsagePercent());
        map.put("disk_usage_percent", row.diskUsagePercent());
        return map;
    }

    private static Map<String, Object> resourceNetworkRate(
        ResourceSnapshotRecord latest,
        ResourceSnapshotRecord previous
    ) {
        var result = new LinkedHashMap<String, Object>();
        result.put("rx_bytes_per_sec", null);
        result.put("tx_bytes_per_sec", null);
        if (latest == null || previous == null) {
            return result;
        }
        double elapsed =
            (latest.collectedAt().toEpochMilli()
                - previous.collectedAt().toEpochMilli()) / 1000.0;
        if (elapsed <= 0) {
            return result;
        }
        if (
            latest.networkRxBytes() != null
                && previous.networkRxBytes() != null
        ) {
            long delta = latest.networkRxBytes() - previous.networkRxBytes();
            if (delta >= 0) {
                result.put("rx_bytes_per_sec", round2(delta / elapsed));
            }
        }
        if (
            latest.networkTxBytes() != null
                && previous.networkTxBytes() != null
        ) {
            long delta = latest.networkTxBytes() - previous.networkTxBytes();
            if (delta >= 0) {
                result.put("tx_bytes_per_sec", round2(delta / elapsed));
            }
        }
        return result;
    }

    private static double round2(double value) {
        return BigDecimal.valueOf(value)
            .setScale(2, RoundingMode.HALF_EVEN)
            .doubleValue();
    }

    // ------------------------------------------------------------------ helpers

    private MachineRecord findMachine(String machineId) {
        return repository
            .findById(machineId)
            .orElseThrow(() -> new ApiError(
                ErrorCode.MACHINE_NOT_FOUND,
                "Machine not found: " + machineId
            ));
    }

    private void checkIdentifierConflicts(
        MachineRecord candidate,
        String skipMachineId
    ) {
        var identifiers = identifiersOf(candidate);
        for (var existing : repository.listAll()) {
            if (existing.machineId().equals(skipMachineId)) {
                continue;
            }
            var overlap = new TreeSet<String>();
            for (var identifier : identifiersOf(existing)) {
                if (identifiers.contains(identifier)) {
                    overlap.add(identifier);
                }
            }
            if (!overlap.isEmpty()) {
                throw new ApiError(
                    ErrorCode.CONFLICT,
                    "Machine identifier already used by "
                        + existing.machineId()
                        + ": "
                        + String.join(", ", overlap)
                );
            }
        }
    }

    private static Set<String> identifiersOf(MachineRecord machine) {
        var identifiers = new java.util.HashSet<String>();
        identifiers.add(machine.machineId());
        if (machine.name() != null) {
            identifiers.add(machine.name());
        }
        if (machine.address() != null) {
            identifiers.add(machine.address());
        }
        identifiers.addAll(machine.aliases());
        return identifiers;
    }

    private String machineStatus(MachineRecord machine, Instant now) {
        if (!machine.enabled()) {
            return "disabled";
        }
        if (machine.lastSeenAt() == null) {
            return "registered";
        }
        long offline = Math.max(1, settings.machineOfflineSeconds());
        if (!machine.lastSeenAt().isBefore(now.minusSeconds(offline))) {
            return "online";
        }
        return "offline";
    }

    private Map<String, Object> machineMap(MachineRecord machine) {
        var now = Timestamps.utcNow();
        var inventory = repository
            .findInventory(machine.machineId())
            .orElse(null);
        return machineToMap(machine, inventory, now);
    }

    private Map<String, Object> machineToMap(
        MachineRecord machine,
        MachineInventoryRecord inventory,
        Instant now
    ) {
        var map = new LinkedHashMap<String, Object>();
        map.put("machine_id", machine.machineId());
        map.put("name", machine.name());
        map.put("address", machine.address());
        map.put("transport", machine.transport());
        map.put("environment", machine.environment());
        map.put("tags", List.copyOf(machine.tags()));
        map.put("aliases", List.copyOf(machine.aliases()));
        map.put("enabled", machine.enabled());
        map.put("status", machineStatus(machine, now));
        map.put("description", machine.description());
        map.put("ssh_user", machine.sshUser());
        map.put("ssh_port", machine.sshPort());
        map.put("ssh_key_env", machine.sshKeyEnv());
        map.put("manifest_path", machine.manifestPath());
        map.put("registered_via", machine.registeredVia());
        map.put("created_at", Timestamps.isoformatZ(machine.createdAt()));
        map.put("updated_at", Timestamps.isoformatZ(machine.updatedAt()));
        map.put("last_seen_at", Timestamps.isoformatZ(machine.lastSeenAt()));
        map.put("latest_inventory", inventorySummary(inventory));
        return map;
    }

    private static Map<String, Object> inventorySummary(
        MachineInventoryRecord inventory
    ) {
        if (inventory == null) {
            return null;
        }
        var report = inventory.report() == null
            ? Map.<String, Object>of()
            : inventory.report();
        var runtime = report.get("runtime_bindings") instanceof Map<?, ?> raw
            ? castMap(raw)
            : null;
        var secret = report.get("secret_scan") instanceof Map<?, ?> raw
            ? castMap(raw)
            : null;
        var summary = new LinkedHashMap<String, Object>();
        summary.put("schema_version", inventory.schemaVersion());
        summary.put("generated_at", inventory.generatedAt());
        summary.put(
            "received_at",
            Timestamps.isoformatZ(inventory.receivedAt())
        );
        summary.put("uploaded_by", inventory.uploadedBy());
        summary.put("ok", inventory.ok());
        summary.put(
            "inventory_ok",
            report.getOrDefault("inventory_ok", inventory.ok())
        );
        summary.put("runtime_ok", report.get("runtime_ok"));
        summary.put(
            "runtime_uncovered_count",
            runtime == null ? null : listSize(runtime.get("uncovered_references"))
        );
        summary.put("secret_ok", report.get("secret_ok"));
        summary.put(
            "secret_findings_count",
            secret == null ? null : secret.get("findings_count")
        );
        summary.put(
            "secret_unreadable_count",
            secret == null ? null : listSize(secret.get("unreadable"))
        );
        summary.put(
            "counts",
            inventory.counts() == null ? Map.of() : inventory.counts()
        );
        summary.put(
            "policy_categories",
            inventory.policyCategories() == null
                ? Map.of()
                : inventory.policyCategories()
        );
        summary.put(
            "unreadable_count",
            report.get("unreadable") instanceof List<?> list
                ? list.size()
                : null
        );
        summary.put(
            "unreadable_policy_categories",
            report.getOrDefault("unreadable_policy_categories", Map.of())
        );
        summary.put(
            "action_catalog_count",
            report.get("action_catalog") instanceof List<?> list
                ? list.size()
                : null
        );
        summary.put("policy", inventory.policy());
        summary.put("policy_rule_count", inventory.policyRuleCount());
        return summary;
    }

    private static Integer listSize(Object value) {
        return value instanceof List<?> list ? list.size() : null;
    }

    private static Map<String, Object> castMap(Map<?, ?> map) {
        var result = new LinkedHashMap<String, Object>();
        map.forEach((key, value) -> result.put(String.valueOf(key), value));
        return result;
    }

    private static String cleanText(String value, String field, int maxLength) {
        if (value == null || value.strip().isEmpty()) {
            throw new ApiError(
                ErrorCode.VALIDATION_ERROR,
                field + " must be a non-empty string"
            );
        }
        var text = value.strip();
        if (
            text.codePoints().anyMatch(codePoint ->
                codePoint < 32 || codePoint == 127
            )
        ) {
            throw new ApiError(
                ErrorCode.VALIDATION_ERROR,
                field + " must not contain control characters"
            );
        }
        if (text.codePointCount(0, text.length()) > maxLength) {
            throw new ApiError(
                ErrorCode.VALIDATION_ERROR,
                field + " exceeds " + maxLength + " characters"
            );
        }
        return text;
    }

    private static List<String> stringList(
        List<String> value,
        String field
    ) {
        if (value == null) {
            return List.of();
        }
        var items = new ArrayList<String>();
        for (var item : value) {
            var text = cleanText(item, field, 64);
            if (!items.contains(text)) {
                items.add(text);
            }
        }
        return List.copyOf(items);
    }

    private static Map<String, Object> mapOf(Object... pairs) {
        var map = new LinkedHashMap<String, Object>();
        for (int index = 0; index < pairs.length; index += 2) {
            map.put(String.valueOf(pairs[index]), pairs[index + 1]);
        }
        return map;
    }
}
