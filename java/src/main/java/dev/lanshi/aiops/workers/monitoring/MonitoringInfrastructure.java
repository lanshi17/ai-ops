package dev.lanshi.aiops.workers.monitoring;

import dev.lanshi.aiops.domain.time.Timestamps;
import dev.lanshi.aiops.infrastructure.config.MachineDefinition;
import java.io.IOException;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import java.util.regex.Pattern;

/**
 * Fixed-script read-only monitoring collection and resource/attack log
 * parsing for local and SSH machines.
 */
public final class MonitoringInfrastructure {

    public static final String RESOURCE_SCRIPT = """
        printf '===HOST===\\n'
        hostname 2>/dev/null || true
        printf '===KERNEL===\\n'
        uname -sr 2>/dev/null || true
        printf '===NPROC===\\n'
        nproc 2>/dev/null || true
        printf '===LOAD===\\n'
        cat /proc/loadavg 2>/dev/null || true
        printf '===UPTIME===\\n'
        cat /proc/uptime 2>/dev/null || true
        printf '===MEM===\\n'
        cat /proc/meminfo 2>/dev/null || true
        printf '===CPU1===\\n'
        cat /proc/stat 2>/dev/null || true
        sleep 0.2 2>/dev/null || true
        printf '===CPU2===\\n'
        cat /proc/stat 2>/dev/null || true
        printf '===DISK===\\n'
        df -B1 / 2>/dev/null | tail -n 1 || true
        printf '===NET===\\n'
        cat /proc/net/dev 2>/dev/null || true
        printf '===GPU===\\n'
        nvidia-smi --query-gpu=index,name,memory.total,memory.used,utilization.gpu,temperature.gpu --format=csv,noheader,nounits 2>/dev/null || true
        """;
    public static final String ATTACK_LOG_SCRIPT = """
        printf '===UFW===\\n'
        if [ -r /var/log/ufw.log ]; then
            tail -n 30000 /var/log/ufw.log 2>/dev/null || true
        else
            sudo -n tail -n 30000 /var/log/ufw.log 2>/dev/null || true
        fi
        printf '===AUTH===\\n'
        if [ -r /var/log/auth.log ]; then
            tail -n 20000 /var/log/auth.log 2>/dev/null || true
        else
            sudo -n tail -n 20000 /var/log/auth.log 2>/dev/null || true
        fi
        """;
    private static final List<String> RESOURCE_SECTIONS = List.of(
        "HOST",
        "KERNEL",
        "NPROC",
        "LOAD",
        "UPTIME",
        "MEM",
        "CPU1",
        "CPU2",
        "DISK",
        "NET",
        "GPU"
    );
    private static final Pattern SYSLOG_TS = Pattern.compile(
        "^(?<month>[A-Z][a-z]{2})\\s+(?<day>\\d{1,2})\\s+(?<time>\\d{2}:\\d{2}:\\d{2})"
    );
    private static final Pattern ISO_TS = Pattern.compile(
        "^(?<ts>\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?(?:[+-]\\d{2}:?\\d{2}|Z)?)"
    );
    private static final Pattern UFW_ACTION = Pattern.compile(
        "\\[UFW (?<action>BLOCK|DROP|REJECT|ALLOW)\\]"
    );
    private static final Pattern UFW_SRC = Pattern.compile("(?:^|\\s)SRC=(\\S+)");
    private static final Pattern SSH_FAIL = Pattern.compile(
        "sshd(?:-session)?(?:\\[\\d+\\])?:\\s*(Failed password|Invalid user|Connection closed by invalid user|not allowed because|Connection reset by authenticating user|Connection closed by authenticating user|Did not receive identification string)",
        Pattern.CASE_INSENSITIVE
    );
    private static final Pattern SSH_SRC = Pattern.compile(
        "from\\s+([0-9a-fA-F:.]+)"
    );
    private static final DateTimeFormatter SYSLOG_FORMAT = DateTimeFormatter.ofPattern(
        "yyyy MMM d HH:mm:ss",
        Locale.ENGLISH
    );

    @FunctionalInterface
    public interface ScriptRunner {

        CommandResult run(
            MachineDefinition machine,
            String script,
            double timeout,
            Map<String, String> environment
        );
    }

    public record CommandResult(
        int returncode,
        String stdout,
        String stderr
    ) {}

    public record SshCommand(
        List<String> argv,
        Map<String, String> environment
    ) {}

    private MonitoringInfrastructure() {}

    public static CommandResult runMonitorScript(
        MachineDefinition machine,
        String script,
        double timeout,
        Map<String, String> environment,
        ScriptRunner runner
    ) {
        if (!Double.isFinite(timeout) || timeout <= 0) {
            throw new MonitoringException(
                "monitoring timeout must be positive"
            );
        }
        var env = environment == null
            ? Map.<String, String>of()
            : environment;
        CommandResult result;
        try {
            if (runner != null) {
                result = runner.run(machine, script, timeout, env);
            } else if ("local".equals(machine.transport())) {
                result = runLocal(script, timeout, env);
            } else {
                result = runSsh(machine, script, timeout, env);
            }
        } catch (MonitoringException exception) {
            throw exception;
        } catch (RuntimeException exception) {
            throw new MonitoringException(
                "monitoring command failed: "
                    + exception.getMessage(),
                exception
            );
        }
        if (result == null) {
            throw new MonitoringException(
                "monitoring command failed: no result"
            );
        }
        if (result.returncode() != 0) {
            var output = result.stderr() != null
                    && !result.stderr().strip().isEmpty()
                ? result.stderr()
                : result.stdout();
            var lines = output == null || output.isBlank()
                ? List.<String>of()
                : output.strip().lines().toList();
            var reason = lines.isEmpty()
                ? "command failed"
                : lines.getLast();
            if (reason.length() > 200) {
                reason = reason.substring(0, 200);
            }
            throw new MonitoringException(
                "monitoring command failed (" + result.returncode()
                    + "): " + reason
            );
        }
        return result;
    }

    public static Map<String, Object> collectResources(
        MachineDefinition machine,
        double timeout,
        Map<String, String> environment,
        ScriptRunner runner,
        Instant now
    ) {
        var result = runMonitorScript(
            machine,
            RESOURCE_SCRIPT,
            timeout,
            environment,
            runner
        );
        return parseResourceOutput(
            result.stdout(),
            now == null ? Timestamps.utcNow() : now,
            machine.transport()
        );
    }

    public static Map<String, Object> collectNetworkAttacks(
        MachineDefinition machine,
        double timeout,
        int windowDays,
        Map<String, String> environment,
        ScriptRunner runner,
        Instant now
    ) {
        var current = now == null ? Timestamps.utcNow() : now;
        var result = runMonitorScript(
            machine,
            ATTACK_LOG_SCRIPT,
            timeout,
            environment,
            runner
        );
        return parseAttackLogs(
            result.stdout(),
            current,
            windowDays,
            machine.machineId(),
            machine.transport(),
            100
        );
    }

    public static SshCommand buildSshCommand(
        MachineDefinition machine,
        Map<String, String> environment
    ) {
        var env = environment == null
            ? Map.<String, String>of()
            : environment;
        var remote = machine.sshUser() != null
                && !machine.sshUser().isEmpty()
            ? machine.sshUser() + "@" + machine.address()
            : machine.address();
        var argv = new ArrayList<String>();
        argv.add("ssh");
        argv.addAll(
            List.of(
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                "ConnectTimeout=8",
                "-p",
                String.valueOf(
                    machine.sshPort() > 0 ? machine.sshPort() : 22
                )
            )
        );
        var knownHosts = firstNonEmpty(
            env.get("AIOPS_MONITOR_KNOWN_HOSTS"),
            env.get("AIOPS_SSH_KNOWN_HOSTS"),
            env.get("AIOPS_SSH_KNOWN_HOSTS_PATH")
        );
        if (knownHosts != null) {
            argv.addAll(
                List.of("-o", "UserKnownHostsFile=" + knownHosts)
            );
        }
        String keyPath;
        if (
            machine.sshKeyEnv() != null
                && !machine.sshKeyEnv().isEmpty()
        ) {
            keyPath = env.get(machine.sshKeyEnv());
            if (keyPath == null || keyPath.isEmpty()) {
                throw new MonitoringException(
                    "SSH key environment variable is not set: "
                        + machine.sshKeyEnv()
                );
            }
        } else {
            keyPath = env.get("AIOPS_SSH_KEY_PATH");
        }
        if (keyPath != null && !keyPath.isEmpty()) {
            argv.addAll(List.of("-i", keyPath));
        }
        argv.add(remote);
        argv.add("sh -s");
        var processEnv = new LinkedHashMap<String, String>();
        for (var key : List.of(
            "HOME",
            "PATH",
            "SSH_AUTH_SOCK",
            "USER",
            "LOGNAME"
        )) {
            if (env.containsKey(key)) {
                processEnv.put(key, env.get(key));
            }
        }
        return new SshCommand(
            Collections.unmodifiableList(argv),
            Collections.unmodifiableMap(processEnv)
        );
    }

    public static Map<String, Object> parseResourceOutput(
        String raw,
        Instant collectedAt,
        String source
    ) {
        var sections = splitSections(
            raw == null ? "" : raw,
            RESOURCE_SECTIONS
        );
        var hostname = cropOrNull(first(sections.get("HOST")), 256);
        var kernel = cropOrNull(first(sections.get("KERNEL")), 256);
        Integer cores = null;
        var nproc = first(sections.get("NPROC"));
        if (!nproc.isEmpty()) {
            try {
                cores = Integer.parseInt(nproc);
            } catch (NumberFormatException ignored) {
                cores = null;
            }
        }
        if (cores != null && (cores < 1 || cores > 4096)) {
            cores = null;
        }
        var loadParts = first(sections.get("LOAD")).split("\\s+");
        var load1 = loadParts.length > 0
            ? optionalDouble(loadParts[0])
            : null;
        var load5 = loadParts.length > 1
            ? optionalDouble(loadParts[1])
            : null;
        var load15 = loadParts.length > 2
            ? optionalDouble(loadParts[2])
            : null;
        var uptimeParts = first(sections.get("UPTIME")).split("\\s+");
        var uptime = uptimeParts.length > 0
            ? optionalDouble(uptimeParts[0])
            : null;
        var cpu1 = sections.get("CPU1").stream()
            .filter(line -> line.startsWith("cpu "))
            .toList();
        var cpu2 = sections.get("CPU2").stream()
            .filter(line -> line.startsWith("cpu "))
            .toList();
        var usage = !cpu1.isEmpty() && !cpu2.isEmpty()
            ? cpuUsage(cpu1.getFirst(), cpu2.getFirst())
            : null;
        var cpu = new LinkedHashMap<String, Object>();
        cpu.put("usage_percent", usage);
        cpu.put("load_1", load1);
        cpu.put("load_5", load5);
        cpu.put("load_15", load15);
        cpu.put("cores", cores);
        var report = new LinkedHashMap<String, Object>();
        report.put("schema_version", 1);
        report.put("collected_at", Timestamps.isoformatZ(collectedAt));
        report.put("source", source);
        report.put("hostname", hostname);
        report.put("os", null);
        report.put("kernel", kernel);
        report.put("cpu", cpu);
        report.put("memory", memoryMetrics(sections.get("MEM")));
        report.put("disk", diskMetrics(sections.get("DISK")));
        report.put("gpu", gpuMetrics(sections.get("GPU")));
        report.put("network", networkMetrics(sections.get("NET")));
        report.put("uptime_seconds", uptime);
        return report;
    }

    public static Map<String, Object> parseAttackLogs(
        String raw,
        Instant now,
        int windowDays,
        String machineId,
        String source,
        int maxEvents
    ) {
        int window = Math.max(1, Math.min(windowDays, 14));
        var today = now.atZone(ZoneOffset.UTC).toLocalDate();
        var startDay = today.minusDays(window - 1);
        var sections = splitSections(
            raw == null ? "" : raw,
            List.of("UFW", "AUTH")
        );
        var counter = new TreeMap<LocalDate, AttackBucket>();
        var ufwSeen = parseAttackLines(
            sections.get("UFW"),
            now,
            startDay,
            "ufw",
            counter
        );
        var authSeen = parseAttackLines(
            sections.get("AUTH"),
            now,
            startDay,
            "sshd",
            counter
        );
        var daily = new ArrayList<Map<String, Object>>();
        var events = new ArrayList<Map<String, Object>>();
        for (int offset = 0; offset < window; offset++) {
            var day = startDay.plusDays(offset);
            var bucket = counter.get(day);
            if (bucket == null) {
                var empty = new LinkedHashMap<String, Object>();
                empty.put("day", day.toString());
                empty.put("attempts", 0);
                empty.put("blocked", 0);
                empty.put("unique_sources", 0);
                empty.put("unique_blocked_sources", 0);
                empty.put("top_sources", List.of());
                empty.put("source_ips", List.of());
                empty.put("by_type", Map.of());
                empty.put("by_sensor", Map.of());
                empty.put("by_action", Map.of());
                daily.add(empty);
                continue;
            }
            var topSources = new ArrayList<Map<String, Object>>();
            for (var entry : bucket.sources.topN(10)) {
                var item = new LinkedHashMap<String, Object>();
                item.put("ip", entry.getKey());
                item.put("count", entry.getValue());
                topSources.add(item);
            }
            var sourceIps = bucket.sources.topN(500).stream()
                .map(Map.Entry::getKey)
                .toList();
            var dailyEntry = new LinkedHashMap<String, Object>();
            dailyEntry.put("day", day.toString());
            dailyEntry.put("attempts", bucket.attempts);
            dailyEntry.put("blocked", bucket.blocked);
            dailyEntry.put("unique_sources", bucket.sources.size());
            dailyEntry.put(
                "unique_blocked_sources",
                bucket.sources.size()
            );
            dailyEntry.put("top_sources", topSources);
            dailyEntry.put("source_ips", sourceIps);
            dailyEntry.put("by_type", new TreeMap<>(bucket.byType));
            dailyEntry.put("by_sensor", new TreeMap<>(bucket.bySensor));
            dailyEntry.put("by_action", new TreeMap<>(bucket.byAction));
            dailyEntry.put(
                "first_seen_at",
                Timestamps.isoformatZ(bucket.firstSeen)
            );
            dailyEntry.put(
                "last_seen_at",
                Timestamps.isoformatZ(bucket.lastSeen)
            );
            daily.add(dailyEntry);
            if (
                machineId != null
                    && !machineId.isEmpty()
                    && events.size() < maxEvents
            ) {
                var occurred = LocalDateTime.of(
                    day.getYear(),
                    day.getMonthValue(),
                    day.getDayOfMonth(),
                    12,
                    0
                ).toInstant(ZoneOffset.UTC);
                var bySensor = new TreeMap<String, Counter>();
                for (var sourceEntry : bucket.sourceDetails.entrySet()) {
                    for (var typeEntry : sourceEntry.getValue()
                        .entrySet()) {
                        bySensor.computeIfAbsent(
                            typeEntry.getKey(),
                            key -> new Counter()
                        ).add(sourceEntry.getKey(), typeEntry.getValue());
                    }
                }
                for (var typeEntry : bySensor.entrySet()) {
                    if (events.size() >= maxEvents) {
                        break;
                    }
                    var eventType = typeEntry.getKey();
                    var sourceCounts = typeEntry.getValue();
                    var top = sourceCounts.topN(1).getFirst();
                    var topIp = top.getKey();
                    var topCount = top.getValue();
                    var sensorName = "ufw_block".equals(eventType)
                        ? "ufw"
                        : "sshd";
                    var externalId = "collector:"
                        + machineId + ":" + day + ":" + sensorName
                        + ":" + topIp;
                    if (externalId.length() > 128) {
                        externalId = externalId.substring(0, 128);
                    }
                    var details = new LinkedHashMap<String, Object>();
                    details.put("day", day.toString());
                    details.put("aggregated", true);
                    details.put(
                        "source_count",
                        sourceCounts.size()
                    );
                    details.put("day_attempts", bucket.attempts);
                    details.put("day_blocked", bucket.blocked);
                    var seen = new LinkedHashMap<String, Object>();
                    seen.put("ufw", ufwSeen);
                    seen.put("sshd", authSeen);
                    details.put("sensor_seen", seen);
                    var event = new LinkedHashMap<String, Object>();
                    event.put("external_id", externalId);
                    event.put("sensor", sensorName);
                    event.put("event_type", eventType);
                    event.put(
                        "severity",
                        "ssh_auth_failure".equals(eventType)
                            ? "medium"
                            : "high"
                    );
                    event.put("action", "blocked");
                    event.put("src_ip", topIp);
                    event.put(
                        "occurred_at",
                        Timestamps.isoformatZ(occurred)
                    );
                    event.put("occurrences", topCount);
                    event.put("details", details);
                    events.add(event);
                }
            }
        }
        var report = new LinkedHashMap<String, Object>();
        report.put("schema_version", 1);
        report.put("collected_at", Timestamps.isoformatZ(now));
        report.put("source", source);
        report.put("window_days", window);
        report.put("daily", daily);
        report.put(
            "events",
            events.size() > maxEvents
                ? events.subList(0, maxEvents)
                : events
        );
        return report;
    }

    public static Instant parseLogTimestamp(String line, Instant now) {
        var iso = ISO_TS.matcher(line == null ? "" : line);
        if (iso.find()) {
            var text = iso.group("ts");
            try {
                return Timestamps.parseDatetime(text);
            } catch (IllegalArgumentException exception) {
                return null;
            }
        }
        var syslog = SYSLOG_TS.matcher(line == null ? "" : line);
        if (!syslog.find()) {
            return null;
        }
        try {
            var parsed = LocalDateTime.parse(
                now.atZone(ZoneOffset.UTC).getYear()
                    + " " + syslog.group("month")
                    + " " + syslog.group("day")
                    + " " + syslog.group("time"),
                SYSLOG_FORMAT
            ).toInstant(ZoneOffset.UTC);
            var current = now.atZone(ZoneOffset.UTC)
                .toLocalDateTime()
                .toInstant(ZoneOffset.UTC);
            if (parsed.isAfter(current.plusSeconds(86400))) {
                try {
                    parsed = LocalDateTime.parse(
                        (now.atZone(ZoneOffset.UTC).getYear() - 1)
                            + " " + syslog.group("month")
                            + " " + syslog.group("day")
                            + " " + syslog.group("time"),
                        SYSLOG_FORMAT
                    ).toInstant(ZoneOffset.UTC);
                } catch (DateTimeParseException exception) {
                    return null;
                }
            }
            return parsed;
        } catch (DateTimeParseException exception) {
            return null;
        }
    }

    private static boolean parseAttackLines(
        List<String> lines,
        Instant now,
        LocalDate startDay,
        String sensor,
        Map<LocalDate, AttackBucket> counter
    ) {
        boolean sensorSeen = false;
        for (var line : lines == null ? List.<String>of() : lines) {
            if (line.strip().isEmpty()) {
                continue;
            }
            sensorSeen = true;
            var timestamp = parseLogTimestamp(line, now);
            if (timestamp == null) {
                continue;
            }
            var day = timestamp.atZone(ZoneOffset.UTC).toLocalDate();
            if (
                day.isBefore(startDay)
                    || day.isAfter(now.atZone(ZoneOffset.UTC).toLocalDate())
            ) {
                continue;
            }
            var bucket = counter.computeIfAbsent(
                day,
                key -> new AttackBucket(timestamp)
            );
            if ("ufw".equals(sensor)) {
                var action = UFW_ACTION.matcher(line);
                if (!action.find()) {
                    continue;
                }
                var actionValue = action.group("action");
                if (!List.of("BLOCK", "DROP", "REJECT").contains(actionValue)) {
                    continue;
                }
                var src = ufwField(UFW_SRC, line);
                if (!isPublicSource(src)) {
                    continue;
                }
                var dport = ufwField(Pattern.compile(
                    "(?:^|\\s)DPT=(\\S+)"
                ), line);
                bucket.attempts++;
                bucket.blocked++;
                bucket.sources.add(src);
                bucket.byType.merge("ufw_block", 1, Integer::sum);
                bucket.bySensor.merge("ufw", 1, Integer::sum);
                bucket.byAction.merge(
                    actionValue.toLowerCase(Locale.ROOT),
                    1,
                    Integer::sum
                );
                if (dport != null && !dport.isEmpty()) {
                    bucket.ports.merge(dport, 1, Integer::sum);
                }
                bucket.sourceDetail(src).merge(
                    "ufw_block",
                    1,
                    Integer::sum
                );
                bucket.touch(timestamp);
            } else {
                if (
                    !line.contains("sshd")
                        || !SSH_FAIL.matcher(line).find()
                ) {
                    continue;
                }
                var sourceMatch = SSH_SRC.matcher(line);
                var src = sourceMatch.find()
                    ? sourceMatch.group(1)
                    : "";
                if (!isPublicSource(src)) {
                    continue;
                }
                bucket.attempts++;
                bucket.blocked++;
                bucket.sources.add(src);
                bucket.byType.merge(
                    "ssh_auth_failure",
                    1,
                    Integer::sum
                );
                bucket.bySensor.merge("sshd", 1, Integer::sum);
                bucket.byAction.merge("rejected", 1, Integer::sum);
                bucket.sourceDetail(src).merge(
                    "ssh_auth_failure",
                    1,
                    Integer::sum
                );
                bucket.touch(timestamp);
            }
        }
        return sensorSeen;
    }

    private static String ufwField(Pattern pattern, String line) {
        var matcher = pattern.matcher(line);
        return matcher.find() ? matcher.group(1) : null;
    }

    private static boolean isPublicSource(String value) {
        if (value == null || value.isEmpty()) {
            return false;
        }
        if (!value.contains(":") && !value.matches("\\d{1,3}(\\.\\d{1,3}){3}")) {
            return false;
        }
        try {
            var address = InetAddress.getByName(value);
            if (
                address.isAnyLocalAddress()
                    || address.isLoopbackAddress()
                    || address.isLinkLocalAddress()
                    || address.isSiteLocalAddress()
                    || address.isMulticastAddress()
            ) {
                return false;
            }
            if (address.getAddress().length == 4) {
                int first = address.getAddress()[0] & 0xff;
                int second = address.getAddress()[1] & 0xff;
                if (
                    first == 10
                        || (first == 172 && second >= 16 && second <= 31)
                        || (first == 100 && second >= 64 && second <= 127)
                        || (first == 169 && second == 254)
                        || first == 0
                        || first >= 224
                ) {
                    return false;
                }
            }
            return true;
        } catch (UnknownHostException exception) {
            return false;
        }
    }

    private static final class AttackBucket {

        int attempts;
        int blocked;
        final Counter sources = new Counter();
        final Map<String, Integer> byType = new TreeMap<>();
        final Map<String, Integer> bySensor = new TreeMap<>();
        final Map<String, Integer> byAction = new TreeMap<>();
        final Map<String, Integer> ports = new TreeMap<>();
        final Map<String, Map<String, Integer>> sourceDetails =
            new LinkedHashMap<>();
        Instant firstSeen;
        Instant lastSeen;

        AttackBucket(Instant timestamp) {
            firstSeen = timestamp;
            lastSeen = timestamp;
        }

        Map<String, Integer> sourceDetail(String source) {
            return sourceDetails.computeIfAbsent(
                source,
                key -> new LinkedHashMap<>()
            );
        }

        void touch(Instant timestamp) {
            if (timestamp.isBefore(firstSeen)) {
                firstSeen = timestamp;
            }
            if (timestamp.isAfter(lastSeen)) {
                lastSeen = timestamp;
            }
        }
    }

    private static final class Counter {

        private final LinkedHashMap<String, Integer> counts =
            new LinkedHashMap<>();

        void add(String key) {
            add(key, 1);
        }

        void add(String key, int amount) {
            counts.merge(key, amount, Integer::sum);
        }

        int size() {
            return counts.size();
        }

        List<Map.Entry<String, Integer>> topN(int limit) {
            return counts.entrySet().stream()
                .sorted(
                    Map.Entry.<String, Integer>comparingByValue()
                        .reversed()
                )
                .limit(limit)
                .toList();
        }
    }

    private static Map<String, Object> memoryMetrics(
        List<String> lines
    ) {
        var values = new LinkedHashMap<String, Long>();
        for (var line : lines == null ? List.<String>of() : lines) {
            int colon = line.indexOf(':');
            if (colon < 0) {
                continue;
            }
            var key = line.substring(0, colon).strip();
            var rest = line.substring(colon + 1).strip();
            if (rest.isEmpty()) {
                continue;
            }
            try {
                long value = Long.parseLong(rest.split("\\s+")[0]);
                values.put(key, value * 1024);
            } catch (NumberFormatException ignored) {
                // Ignore non-numeric lines.
            }
        }
        long total = values.getOrDefault("MemTotal", 0L);
        long available;
        if (values.containsKey("MemAvailable")) {
            available = values.get("MemAvailable");
        } else {
            available = values.getOrDefault("MemFree", 0L)
                + values.getOrDefault("Buffers", 0L)
                + values.getOrDefault("Cached", 0L);
        }
        long used = Math.max(0, total - available);
        long swapTotal = values.getOrDefault("SwapTotal", 0L);
        long swapFree = values.getOrDefault("SwapFree", 0L);
        long swapUsed = Math.max(0, swapTotal - swapFree);
        var result = new LinkedHashMap<String, Object>();
        result.put("total_bytes", total);
        result.put("used_bytes", used);
        result.put("available_bytes", available);
        result.put(
            "usage_percent",
            total > 0 ? round2(used * 100.0 / total) : null
        );
        result.put("swap_total_bytes", swapTotal);
        result.put("swap_used_bytes", swapUsed);
        result.put(
            "swap_usage_percent",
            swapTotal > 0 ? round2(swapUsed * 100.0 / swapTotal) : null
        );
        return result;
    }

    private static Map<String, Object> diskMetrics(
        List<String> lines
    ) {
        var list = lines == null ? List.<String>of() : lines;
        for (int index = list.size() - 1; index >= 0; index--) {
            var parts = list.get(index).strip().split("\\s+");
            if (parts.length < 5) {
                continue;
            }
            long total;
            long used;
            long available;
            try {
                total = Long.parseLong(parts[1]);
                used = Long.parseLong(parts[2]);
                available = Long.parseLong(parts[3]);
            } catch (NumberFormatException exception) {
                continue;
            }
            Double percent = null;
            if (parts[4].endsWith("%")) {
                percent = optionalDouble(
                    parts[4].substring(0, parts[4].length() - 1)
                );
            }
            if (percent == null && total != 0) {
                percent = round2(used * 100.0 / total);
            }
            var result = new LinkedHashMap<String, Object>();
            result.put(
                "mount_point",
                parts.length > 5 ? parts[5] : "/"
            );
            result.put("total_bytes", total);
            result.put("used_bytes", used);
            result.put("available_bytes", available);
            result.put("usage_percent", percent);
            return result;
        }
        var empty = new LinkedHashMap<String, Object>();
        empty.put("mount_point", "/");
        empty.put("total_bytes", 0);
        empty.put("used_bytes", 0);
        empty.put("usage_percent", null);
        return empty;
    }

    private static Map<String, Object> networkMetrics(
        List<String> lines
    ) {
        var interfaces = new ArrayList<Map<String, Object>>();
        long totalRx = 0;
        long totalTx = 0;
        for (var line : lines == null ? List.<String>of() : lines) {
            int colon = line.indexOf(':');
            if (colon < 0) {
                continue;
            }
            var name = line.substring(0, colon).strip();
            if (name.isEmpty() || "lo".equals(name)) {
                continue;
            }
            var parts = line.substring(colon + 1).strip().split("\\s+");
            if (parts.length < 12) {
                continue;
            }
            try {
                long rxBytes = Long.parseLong(parts[0]);
                long rxPackets = Long.parseLong(parts[1]);
                long rxErrors = Long.parseLong(parts[2]);
                long txBytes = Long.parseLong(parts[8]);
                long txPackets = Long.parseLong(parts[9]);
                long txErrors = Long.parseLong(parts[10]);
                totalRx += rxBytes;
                totalTx += txBytes;
                var item = new LinkedHashMap<String, Object>();
                item.put("name", name);
                item.put("rx_bytes", rxBytes);
                item.put("tx_bytes", txBytes);
                item.put("rx_packets", rxPackets);
                item.put("tx_packets", txPackets);
                item.put("rx_errors", rxErrors);
                item.put("tx_errors", txErrors);
                interfaces.add(item);
            } catch (NumberFormatException ignored) {
                // Skip malformed interface counters.
            }
        }
        var result = new LinkedHashMap<String, Object>();
        result.put("interfaces", interfaces);
        result.put("rx_bytes_total", totalRx);
        result.put("tx_bytes_total", totalTx);
        return result;
    }

    private static Map<String, Object> gpuMetrics(List<String> lines) {
        var devices = new ArrayList<Map<String, Object>>();
        for (var line : lines == null ? List.<String>of() : lines) {
            if (line.strip().isEmpty()) {
                continue;
            }
            var parts = Arrays.stream(line.split(","))
                .map(String::strip)
                .toList();
            if (parts.size() < 2) {
                continue;
            }
            int index;
            try {
                index = Integer.parseInt(parts.get(0));
            } catch (NumberFormatException exception) {
                continue;
            }
            var name = parts.get(1);
            if (name.isEmpty()) {
                continue;
            }
            if (name.length() > 128) {
                name = name.substring(0, 128);
            }
            var device = new LinkedHashMap<String, Object>();
            device.put("index", index);
            device.put("name", name);
            device.put(
                "memory_total_mb",
                parts.size() > 2 ? optionalDouble(parts.get(2)) : null
            );
            device.put(
                "memory_used_mb",
                parts.size() > 3 ? optionalDouble(parts.get(3)) : null
            );
            device.put(
                "utilization_percent",
                parts.size() > 4 ? optionalDouble(parts.get(4)) : null
            );
            device.put(
                "temperature_c",
                parts.size() > 5 ? optionalDouble(parts.get(5)) : null
            );
            devices.add(device);
        }
        var result = new LinkedHashMap<String, Object>();
        result.put("available", !devices.isEmpty());
        result.put("count", devices.size());
        result.put("devices", devices);
        return result;
    }

    private static Double cpuUsage(
        String previousLine,
        String currentLine
    ) {
        var before = cpuFields(previousLine);
        var after = cpuFields(currentLine);
        if (before == null || after == null) {
            return null;
        }
        long total = 0;
        var delta = new long[before.length];
        for (int index = 0; index < before.length; index++) {
            delta[index] = Math.max(0, after[index] - before[index]);
            total += delta[index];
        }
        if (total <= 0) {
            return null;
        }
        long idle = delta[3] + (delta.length > 4 ? delta[4] : 0);
        return round2(
            Math.max(
                0.0,
                Math.min(100.0, (total - idle) * 100.0 / total)
            )
        );
    }

    private static long[] cpuFields(String line) {
        var parts = line.strip().split("\\s+");
        if (parts.length == 0 || !"cpu".equals(parts[0])) {
            return null;
        }
        int count = Math.min(8, parts.length - 1);
        var values = new long[count];
        for (int index = 0; index < count; index++) {
            try {
                values[index] = Long.parseLong(parts[index + 1]);
            } catch (NumberFormatException exception) {
                return null;
            }
        }
        return values;
    }

    private static Map<String, List<String>> splitSections(
        String raw,
        List<String> names
    ) {
        var wanted = new LinkedHashSet<>(names);
        var sections = new LinkedHashMap<String, List<String>>();
        for (var name : names) {
            sections.put(name, new ArrayList<>());
        }
        String current = null;
        for (var line : raw.split("\\R", -1)) {
            var stripped = line.strip();
            if (
                stripped.startsWith("===")
                    && stripped.endsWith("===")
            ) {
                var marker = stripped.substring(3, stripped.length() - 3)
                    .strip()
                    .toUpperCase(Locale.ROOT);
                current = wanted.contains(marker) ? marker : null;
                continue;
            }
            if (current != null) {
                sections.get(current).add(line);
            }
        }
        return sections;
    }

    private static String first(List<String> lines) {
        return lines == null || lines.isEmpty()
            ? ""
            : lines.getFirst().strip();
    }

    private static String cropOrNull(String value, int maxLength) {
        if (value == null || value.isEmpty()) {
            return null;
        }
        return value.length() <= maxLength
            ? value
            : value.substring(0, maxLength);
    }

    private static Double optionalDouble(String text) {
        if (text == null) {
            return null;
        }
        var cleaned = text.strip();
        if (
            cleaned.isEmpty()
                || List.of("[N/A]", "N/A", "NA", "NONE", "-").contains(
                    cleaned.toUpperCase(Locale.ROOT)
                )
        ) {
            return null;
        }
        try {
            return Double.parseDouble(cleaned);
        } catch (NumberFormatException exception) {
            return null;
        }
    }

    private static double round2(double value) {
        return Math.round(value * 100.0) / 100.0;
    }

    private static String firstNonEmpty(String... values) {
        for (var value : values) {
            if (value != null && !value.isEmpty()) {
                return value;
            }
        }
        return null;
    }

    private static CommandResult runLocal(
        String script,
        double timeout,
        Map<String, String> env
    ) {
        var command = List.of("sh", "-s");
        return runProcess(
            command,
            script,
            timeout,
            new LinkedHashMap<>(env),
            "local monitoring command"
        );
    }

    private static CommandResult runSsh(
        MachineDefinition machine,
        String script,
        double timeout,
        Map<String, String> env
    ) {
        var command = buildSshCommand(machine, env);
        return runProcess(
            command.argv(),
            script,
            timeout,
            new LinkedHashMap<>(command.environment()),
            "SSH monitoring command"
        );
    }

    private static CommandResult runProcess(
        List<String> argv,
        String stdin,
        double timeout,
        Map<String, String> environment,
        String label
    ) {
        Process process;
        try {
            var builder = new ProcessBuilder(argv);
            builder.environment().clear();
            builder.environment().putAll(environment);
            process = builder.start();
        } catch (IOException exception) {
            throw new MonitoringException(
                label + " could not start",
                exception
            );
        }
        var executor = Executors.newVirtualThreadPerTaskExecutor();
        try {
            process.getOutputStream().write(
                stdin.getBytes(StandardCharsets.UTF_8)
            );
            process.getOutputStream().close();
            var stdoutFuture = CompletableFuture.supplyAsync(
                () -> readStream(process.getInputStream()),
                executor
            );
            var stderrFuture = CompletableFuture.supplyAsync(
                () -> readStream(process.getErrorStream()),
                executor
            );
            boolean finished = process.waitFor(
                Math.max(
                    1L,
                    (long) Math.ceil(timeout * 1000.0)
                ),
                TimeUnit.MILLISECONDS
            );
            if (!finished) {
                process.destroyForcibly();
                throw new MonitoringException(
                    label + " timed out"
                );
            }
            return new CommandResult(
                process.exitValue(),
                stdoutFuture.get(5, TimeUnit.SECONDS),
                stderrFuture.get(5, TimeUnit.SECONDS)
            );
        } catch (MonitoringException exception) {
            throw exception;
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            process.destroyForcibly();
            throw new MonitoringException(
                label + " timed out",
                exception
            );
        } catch (Exception exception) {
            process.destroyForcibly();
            throw new MonitoringException(
                label + " failed",
                exception
            );
        } finally {
            executor.shutdownNow();
            try {
                process.getInputStream().close();
            } catch (IOException ignored) {
                // Best-effort cleanup.
            }
            try {
                process.getErrorStream().close();
            } catch (IOException ignored) {
                // Best-effort cleanup.
            }
        }
    }

    private static String readStream(java.io.InputStream input) {
        try (input) {
            return new String(
                input.readAllBytes(),
                StandardCharsets.UTF_8
            );
        } catch (IOException exception) {
            return "";
        }
    }
}
