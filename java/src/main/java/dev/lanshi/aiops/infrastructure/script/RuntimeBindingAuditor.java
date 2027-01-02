package dev.lanshi.aiops.infrastructure.script;

import dev.lanshi.aiops.infrastructure.execution.manifest.ScriptPathExpander;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Pattern;
import tools.jackson.databind.json.JsonMapper;

/**
 * Audits systemd/cron script references against the managed script inventory.
 */
public final class RuntimeBindingAuditor {

    public static final List<String> DEFAULT_UNIT_DIRS = List.of(
        "/etc/systemd/system",
        "/usr/lib/systemd/system",
        "~/.config/systemd/user"
    );
    public static final List<String> DEFAULT_CRON_DIRS = List.of(
        "/etc/cron.d",
        "/etc/cron.daily",
        "/etc/cron.weekly",
        "/etc/cron.monthly"
    );
    private static final List<String> SYSTEM_BINARY_PREFIXES = List.of(
        "/bin/",
        "/sbin/",
        "/usr/bin/",
        "/usr/sbin/"
    );
    private static final List<String> LOCAL_SCRIPT_PREFIXES = List.of(
        "/home/",
        "/root/",
        "/tmp/",
        "/usr/local/",
        "/mnt/data/",
        "/opt/",
        "/srv/"
    );
    private static final Set<String> SCRIPT_SUFFIXES = Set.of(
        ".sh",
        ".bash",
        ".zsh",
        ".py",
        ".mjs"
    );
    private static final Set<String> UNCOVERED_CLASSIFICATIONS = Set.of(
        "script_not_in_inventory",
        "missing_path",
        "symlink_other",
        "unmanaged",
        "managed_drift",
        "managed_unverified",
        "managed_invalid",
        "unreadable"
    );
    private static final Pattern EXEC = Pattern.compile(
        "^\\s*(ExecStart|ExecStop|ExecReload)\\s*=\\s*(.*)$"
    );
    private static final Pattern EXEC_PREFIX = Pattern.compile(
        "^[-@:+!]+\\s*"
    );
    private static final DateTimeFormatter GENERATED_AT =
        DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'")
            .withZone(ZoneOffset.UTC);
    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );

    public Map<String, String> inventoryMapFromDocument(
        Map<String, Object> document
    ) {
        if (!(document.get("scripts") instanceof List<?> scripts)) {
            throw new RuntimeBindingException(
                "inventory JSON is missing scripts list"
            );
        }
        var mapping = new LinkedHashMap<String, String>();
        for (var item : scripts) {
            if (
                item instanceof Map<?, ?> map
                    && map.get("path") instanceof String path
            ) {
                mapping.put(path, stringOrUnknown(map.get("status")));
            }
        }
        if (
            document.get("manifest_scripts") instanceof List<?> manifestScripts
        ) {
            var manifestStatus = Map.of(
                "ok",
                "managed",
                "unverified",
                "managed",
                "drift",
                "managed_drift",
                "missing",
                "missing_path",
                "unreadable",
                "unreadable"
            );
            for (var item : manifestScripts) {
                if (
                    !(item instanceof Map<?, ?> map)
                        || !(map.get("path") instanceof String path)
                ) {
                    continue;
                }
                var status = stringOrUnknown(map.get("status"));
                mapping.put(
                    path,
                    manifestStatus.getOrDefault(status, status)
                );
            }
        }
        return mapping;
    }

    public Map<String, String> loadInventoryMap(Path rawPath) {
        var path = ScriptPathExpander
            .expandUserPath(rawPath)
            .toAbsolutePath()
            .normalize();
        String raw;
        try {
            raw = Files.readString(path, StandardCharsets.UTF_8);
        } catch (IOException exception) {
            throw new RuntimeBindingException(
                "unable to read inventory JSON " + path + ": "
                    + exception.getMessage()
            );
        }
        Object parsed;
        try {
            parsed = CODEC.parse(raw);
        } catch (RuntimeException exception) {
            throw new RuntimeBindingException(
                "inventory JSON is invalid: " + exception.getMessage()
            );
        }
        if (!(parsed instanceof Map<?, ?> map)) {
            throw new RuntimeBindingException(
                "inventory JSON root must be an object"
            );
        }
        var document = new LinkedHashMap<String, Object>();
        map.forEach((key, value) ->
            document.put(String.valueOf(key), value)
        );
        return inventoryMapFromDocument(document);
    }

    public Map<String, Object> audit(
        Path inventoryPath,
        List<Path> unitDirs,
        List<Path> cronDirs
    ) {
        var inventoryFile = ScriptPathExpander
            .expandUserPath(inventoryPath)
            .toAbsolutePath()
            .normalize();
        var inventory = loadInventoryMap(inventoryFile);
        return auditFromMap(
            inventory,
            unitDirs,
            cronDirs,
            inventoryFile.toString()
        );
    }

    public Map<String, Object> auditFromMap(
        Map<String, String> inventory,
        List<Path> unitDirs,
        List<Path> cronDirs,
        String inventoryLabel
    ) {
        var references = collectReferences(unitDirs, cronDirs);
        var seen = new LinkedHashMap<String, Map<String, Object>>();
        for (var reference : references) {
            var classification = classify(reference, inventory);
            reference.put("inventory_classification", classification);
            var key = reference.get("source_type") + "\0"
                + reference.get("script_path_candidate");
            seen.putIfAbsent(key, reference);
        }
        var deduped = new ArrayList<>(seen.values());
        deduped.sort(
            Comparator.comparing(
                (Map<String, Object> item) ->
                    String.valueOf(
                        item.get("script_path_candidate")
                    )
            ).thenComparing(item ->
                String.valueOf(item.get("source_type"))
            )
        );
        var uncovered = deduped.stream()
            .filter(item ->
                UNCOVERED_CLASSIFICATIONS.contains(
                    String.valueOf(
                        item.get("inventory_classification")
                    )
                )
            )
            .toList();
        var classificationCounts = new TreeMap<String, Integer>();
        for (var item : deduped) {
            classificationCounts.merge(
                String.valueOf(
                    item.get("inventory_classification")
                ),
                1,
                Integer::sum
            );
        }
        var report = new LinkedHashMap<String, Object>();
        report.put("schema_version", 1);
        report.put(
            "generated_at",
            GENERATED_AT.format(Instant.now())
        );
        report.put("inventory", inventoryLabel);
        report.put("references_count", deduped.size());
        report.put("classification_counts", classificationCounts);
        report.put(
            "uncovered_references",
            List.copyOf(uncovered)
        );
        report.put("references", List.copyOf(deduped));
        report.put("ok", uncovered.isEmpty());
        return report;
    }

    private List<Map<String, Object>> collectReferences(
        List<Path> unitDirs,
        List<Path> cronDirs
    ) {
        var references = new ArrayList<Map<String, Object>>();
        var effectiveUnitDirs = unitDirs == null
            ? DEFAULT_UNIT_DIRS.stream()
                .map(Path::of)
                .map(ScriptPathExpander::expandUserPath)
                .toList()
            : unitDirs;
        var effectiveCronDirs = cronDirs == null
            ? DEFAULT_CRON_DIRS.stream()
                .map(Path::of)
                .map(ScriptPathExpander::expandUserPath)
                .toList()
            : cronDirs;
        for (var rawDirectory : effectiveUnitDirs) {
            var directory = expandDir(rawDirectory);
            if (!Files.isDirectory(directory)) {
                continue;
            }
            var units = new ArrayList<Path>();
            try (var stream = Files.list(directory)) {
                stream.filter(path ->
                    path.getFileName().toString().endsWith(".service")
                ).forEach(units::add);
            } catch (IOException exception) {
                continue;
            }
            units.sort(Comparator.comparing(Path::toString));
            for (var unit : units) {
                List<String> lines;
                try {
                    lines = Files.readAllLines(
                        unit,
                        StandardCharsets.UTF_8
                    );
                } catch (IOException exception) {
                    continue;
                }
                for (var line : lines) {
                    var matcher = EXEC.matcher(line);
                    if (!matcher.matches()) {
                        continue;
                    }
                    var rawCommand = matcher.group(2).strip();
                    var command = EXEC_PREFIX.matcher(rawCommand)
                        .replaceFirst("")
                        .strip();
                    if (command.isEmpty()) {
                        continue;
                    }
                    var tokens = command.split("\\s+");
                    if (tokens.length == 0 || tokens[0].isEmpty()) {
                        continue;
                    }
                    var candidates = new ArrayList<String>();
                    int limit = Math.min(3, tokens.length);
                    for (int index = 0; index < limit; index++) {
                        var candidate = tokens[index].split(";")[0];
                        if (isPathCandidate(candidate)) {
                            candidates.add(candidate);
                        }
                    }
                    if (candidates.isEmpty()) {
                        continue;
                    }
                    var candidate = candidates.getFirst();
                    var reference = new LinkedHashMap<String, Object>();
                    reference.put("source_type", "systemd");
                    reference.put("unit", unit.toString());
                    reference.put("directive", matcher.group(1));
                    reference.put("executable", tokens[0]);
                    reference.put(
                        "script_path_candidate",
                        candidate
                    );
                    reference.put(
                        "exists",
                        Files.exists(Path.of(candidate))
                    );
                    references.add(reference);
                }
            }
        }
        for (var rawDirectory : effectiveCronDirs) {
            var directory = expandDir(rawDirectory);
            if (!Files.isDirectory(directory)) {
                continue;
            }
            var cronFiles = new ArrayList<Path>();
            try (var stream = Files.list(directory)) {
                stream.filter(path ->
                    Files.isRegularFile(path)
                        && !Files.isSymbolicLink(path)
                ).forEach(cronFiles::add);
            } catch (IOException exception) {
                continue;
            }
            cronFiles.sort(Comparator.comparing(Path::toString));
            for (var cronFile : cronFiles) {
                List<String> lines;
                try {
                    lines = Files.readAllLines(
                        cronFile,
                        StandardCharsets.UTF_8
                    );
                } catch (IOException exception) {
                    continue;
                }
                for (var line : lines) {
                    if (
                        line.isBlank()
                            || line.stripLeading().startsWith("#")
                    ) {
                        continue;
                    }
                    var tokens = line.strip().split("\\s+");
                    for (var token : tokens) {
                        if (!isPathCandidate(token)) {
                            continue;
                        }
                        boolean scriptLike = SCRIPT_SUFFIXES
                            .stream()
                            .anyMatch(token::endsWith)
                            || token.contains("/bin/")
                            || token.contains("/sbin/");
                        if (!scriptLike) {
                            continue;
                        }
                        var reference = new LinkedHashMap<
                            String,
                            Object
                        >();
                        reference.put("source_type", "cron");
                        reference.put("file", cronFile.toString());
                        reference.put(
                            "script_path_candidate",
                            token
                        );
                        reference.put(
                            "exists",
                            Files.exists(Path.of(token))
                        );
                        references.add(reference);
                    }
                }
            }
        }
        return references;
    }

    private static Path expandDir(Path path) {
        try {
            return ScriptPathExpander.expandUserPath(path);
        } catch (RuntimeException exception) {
            return path;
        }
    }

    private static boolean isPathCandidate(String token) {
        if (token == null || !token.startsWith("/")) {
            return false;
        }
        for (var prefix : SYSTEM_BINARY_PREFIXES) {
            if (token.startsWith(prefix)) {
                return false;
            }
        }
        for (var prefix : LOCAL_SCRIPT_PREFIXES) {
            if (token.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    private static boolean looksLikeScript(Path path) {
        var name = path.getFileName().toString();
        int dot = name.lastIndexOf('.');
        var suffix = dot >= 0
            ? name.substring(dot).toLowerCase(Locale.ROOT)
            : "";
        if (SCRIPT_SUFFIXES.contains(suffix)) {
            return true;
        }
        if (suffix.isEmpty() && Files.isRegularFile(path)) {
            try {
                if (Files.size(path) >= 100_000) {
                    return false;
                }
                try (var input = Files.newInputStream(path)) {
                    var header = input.readNBytes(2);
                    return header.length == 2
                        && header[0] == '#'
                        && header[1] == '!';
                }
            } catch (IOException exception) {
                return false;
            }
        }
        return false;
    }

    private static String classify(
        Map<String, Object> reference,
        Map<String, String> inventory
    ) {
        var pathText = String.valueOf(
            reference.get("script_path_candidate")
        );
        var path = Path.of(pathText);
        if (!Files.exists(path)) {
            return "missing_path";
        }
        if (Files.isSymbolicLink(path)) {
            Path targetPath;
            try {
                targetPath = path.toRealPath();
            } catch (IOException exception) {
                targetPath = path.toAbsolutePath().normalize();
            }
            var target = targetPath.toString();
            if (
                target.contains("/uv/tools/")
                    || target.contains("/.local/share/uv/tools/")
            ) {
                return "symlink_external_tool";
            }
            if (
                Files.isRegularFile(targetPath)
                    && !looksLikeScript(targetPath)
            ) {
                return "symlink_external_tool";
            }
            return "symlink_other";
        }
        if (inventory.containsKey(pathText)) {
            var status = inventory.get(pathText);
            return switch (status) {
                case "managed" -> "managed";
                case "ignored" -> "policy_ignored";
                case "duplicate" -> "duplicate";
                case "unmanaged" -> "unmanaged";
                default -> status;
            };
        }
        if (Files.isRegularFile(path) && looksLikeScript(path)) {
            return "script_not_in_inventory";
        }
        return "binary_or_non_script";
    }

    private static String stringOrUnknown(Object value) {
        if (value == null) {
            return "unknown";
        }
        var text = String.valueOf(value);
        return text.isEmpty() ? "unknown" : text;
    }
}
