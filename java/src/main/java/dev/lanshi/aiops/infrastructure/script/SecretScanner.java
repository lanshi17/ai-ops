package dev.lanshi.aiops.infrastructure.script;

import dev.lanshi.aiops.infrastructure.execution.manifest.ScriptPathExpander;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Pattern;
import tools.jackson.databind.json.JsonMapper;

/**
 * Read-only masked scanner for inline credentials in operational scripts.
 * Matched secret values are never retained in output.
 */
public final class SecretScanner {

    public static final int MAX_FILE_BYTES = 2_000_000;
    private static final String SENSITIVE_KEY =
        "(?:api[_-]?token|api[_-]?key|apikey|access[_-]?token|"
            + "refresh[_-]?token|auth[_-]?token|token|client[_-]?secret|"
            + "secret|password|passwd|cookie[_-]?secret|session[_-]?secret|"
            + "private[_-]?key)";
    private static final Pattern QUOTED_ASSIGN = Pattern.compile(
        "(?i)\\b(?<key>" + SENSITIVE_KEY + ")\\b\\s*"
            + "(?::=|=(?!=)|:)\\s*(?<quote>[\"'`])"
            + "(?<value>[^\"'`\\n]{8,})\\k<quote>"
    );
    private static final Pattern UNQUOTED_ASSIGN = Pattern.compile(
        "(?i)^\\s*(?:export\\s+|const\\s+|let\\s+|var\\s+|readonly\\s+)?"
            + "(?<key>" + SENSITIVE_KEY + ")\\s*=\\s*"
            + "(?<value>[A-Za-z0-9_./+=-]{12,})\\s*(?:#.*)?$"
    );
    private static final Pattern KNOWN_TOKEN = Pattern.compile(
        "(?i)\\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|"
            + "gho_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_-]{16,}|"
            + "xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16})\\b"
    );
    private static final List<String> NON_SECRET_MARKERS = List.of(
        "os.environ",
        "process.env",
        "import.meta.env",
        "getenv",
        "${",
        "$(",
        "replace_with",
        "example",
        "placeholder",
        "changeme",
        "dummy",
        "none",
        "null",
        "true",
        "false"
    );
    private static final DateTimeFormatter GENERATED_AT =
        DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'")
            .withZone(ZoneOffset.UTC);
    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );

    public List<Map<String, Object>> scanText(
        String text,
        String path
    ) {
        var findings = new ArrayList<Map<String, Object>>();
        var seen = new HashSet<String>();
        var lines = text == null
            ? List.<String>of()
            : text.lines().toList();
        for (int index = 0; index < lines.size(); index++) {
            int lineNumber = index + 1;
            var line = lines.get(index);
            var stripped = line.strip();
            if (
                stripped.isEmpty()
                    || stripped.startsWith("#")
                    || stripped.startsWith("//")
            ) {
                continue;
            }
            var lineKeys = new HashSet<String>();
            var matcher = QUOTED_ASSIGN.matcher(line);
            while (matcher.find()) {
                if (
                    matcher.start() > 0
                        && "?&/".indexOf(
                            line.charAt(matcher.start() - 1)
                        ) >= 0
                ) {
                    continue;
                }
                var key = matcher.group("key").toLowerCase(
                    Locale.ROOT
                );
                if (!looksLikeLiteralSecret(matcher.group("value"))) {
                    continue;
                }
                var marker = lineNumber + "\0"
                    + "sensitive_assignment" + "\0" + key;
                if (seen.add(marker)) {
                    lineKeys.add("sensitive_assignment\0" + key);
                    findings.add(
                        finding(
                            path,
                            lineNumber,
                            "sensitive_assignment",
                            key
                        )
                    );
                }
            }
            var unquoted = UNQUOTED_ASSIGN.matcher(line);
            if (unquoted.matches()) {
                var key = unquoted.group("key").toLowerCase(
                    Locale.ROOT
                );
                if (looksLikeLiteralSecret(unquoted.group("value"))) {
                    var marker = lineNumber + "\0"
                        + "sensitive_assignment" + "\0" + key;
                    if (seen.add(marker)) {
                        lineKeys.add(
                            "sensitive_assignment\0" + key
                        );
                        findings.add(
                            finding(
                                path,
                                lineNumber,
                                "sensitive_assignment",
                                key
                            )
                        );
                    }
                }
            }
            if (!lineKeys.isEmpty()) {
                continue;
            }
            if (KNOWN_TOKEN.matcher(line).find()) {
                var marker = lineNumber + "\0"
                    + "known_token_prefix" + "\0token_prefix";
                if (seen.add(marker)) {
                    findings.add(
                        finding(
                            path,
                            lineNumber,
                            "known_token_prefix",
                            "token_prefix"
                        )
                    );
                }
            }
        }
        return findings;
    }

    public Map<String, Object> scanPaths(List<Path> rawPaths) {
        var uniquePaths = new ArrayList<Path>();
        var seenPaths = new HashSet<String>();
        for (var rawPath : rawPaths) {
            var path = rawPath == null
                ? null
                : ScriptPathExpander.expandUserPath(rawPath);
            if (path == null) {
                continue;
            }
            var resolvedKey = resolveKey(path);
            if (seenPaths.add(resolvedKey)) {
                uniquePaths.add(path);
            }
        }
        uniquePaths.sort(
            Comparator.comparing(Path::toString)
        );
        var findings = new ArrayList<Map<String, Object>>();
        var unreadable = new ArrayList<Map<String, Object>>();
        int scanned = 0;
        for (var path : uniquePaths) {
            if (!Files.exists(path)) {
                unreadable.add(
                    unreadableEntry(
                        path.toString(),
                        "FileNotFoundError"
                    )
                );
                continue;
            }
            try {
                long size = Files.size(path);
                if (size > MAX_FILE_BYTES) {
                    unreadable.add(
                        unreadableEntry(
                            path.toString(),
                            "FileTooLarge"
                        )
                    );
                    continue;
                }
                var text = new String(
                    Files.readAllBytes(path),
                    StandardCharsets.UTF_8
                );
                scanned++;
                findings.addAll(scanText(text, resolveKey(path)));
            } catch (IOException exception) {
                unreadable.add(
                    unreadableEntry(
                        path.toString(),
                        exception.getClass().getSimpleName()
                    )
                );
            }
        }
        findings.sort(
            Comparator.comparing(
                (Map<String, Object> item) ->
                    String.valueOf(item.get("path"))
            ).thenComparingInt(item ->
                ((Number) item.get("line")).intValue()
            ).thenComparing(item ->
                String.valueOf(item.get("kind"))
            ).thenComparing(item ->
                String.valueOf(item.get("key"))
            )
        );
        var severityCounts = new TreeMap<String, Integer>();
        var kindCounts = new TreeMap<String, Integer>();
        for (var finding : findings) {
            severityCounts.merge(
                String.valueOf(finding.get("severity")),
                1,
                Integer::sum
            );
            kindCounts.merge(
                String.valueOf(finding.get("kind")),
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
        report.put("scanned_files", scanned);
        report.put("findings_count", findings.size());
        report.put("findings", List.copyOf(findings));
        report.put("unreadable", List.copyOf(unreadable));
        report.put("counts_by_severity", severityCounts);
        report.put("counts_by_kind", kindCounts);
        report.put("ok", findings.isEmpty());
        return report;
    }

    public Map<String, Object> scanReportScripts(
        Map<String, Object> report
    ) {
        var paths = new ArrayList<Path>();
        for (var listKey : List.of("scripts", "manifest_scripts")) {
            if (
                report.get(listKey) instanceof List<?> entries
            ) {
                for (var item : entries) {
                    if (
                        item instanceof Map<?, ?> map
                            && map.get("path") instanceof String path
                    ) {
                        paths.add(Path.of(path));
                    }
                }
            }
        }
        return scanPaths(paths);
    }

    public List<Path> pathsFromInventoryFile(Path inventoryPath) {
        var path = ScriptPathExpander
            .expandUserPath(inventoryPath)
            .toAbsolutePath()
            .normalize();
        String raw;
        try {
            raw = Files.readString(path, StandardCharsets.UTF_8);
        } catch (IOException exception) {
            throw new SecretScanException(
                "unable to read inventory JSON " + path + ": "
                    + exception.getMessage()
            );
        }
        Object document;
        try {
            document = CODEC.parse(raw);
        } catch (RuntimeException exception) {
            throw new SecretScanException(
                "inventory JSON is invalid: " + exception.getMessage()
            );
        }
        if (!(document instanceof Map<?, ?> map)) {
            throw new SecretScanException(
                "inventory JSON root must be an object"
            );
        }
        if (!(map.get("scripts") instanceof List<?> scripts)) {
            throw new SecretScanException(
                "inventory JSON is missing scripts list"
            );
        }
        var paths = new ArrayList<Path>();
        collectInventoryPaths(map, "scripts", paths);
        collectInventoryPaths(map, "manifest_scripts", paths);
        return List.copyOf(paths);
    }

    private static void collectInventoryPaths(
        Map<?, ?> document,
        String key,
        List<Path> paths
    ) {
        if (!(document.get(key) instanceof List<?> entries)) {
            return;
        }
        for (var item : entries) {
            if (
                item instanceof Map<?, ?> map
                    && map.get("path") instanceof String path
            ) {
                paths.add(Path.of(path));
            }
        }
    }

    private static boolean looksLikeLiteralSecret(String value) {
        var text = value.strip();
        if (text.length() < 8) {
            return false;
        }
        if (text.chars().anyMatch(Character::isWhitespace)) {
            return false;
        }
        if (
            text.startsWith("$")
                || text.startsWith("<")
                || text.startsWith("{")
                || text.startsWith("%(")
        ) {
            return false;
        }
        var lowered = text.toLowerCase(Locale.ROOT);
        for (var marker : NON_SECRET_MARKERS) {
            if (lowered.contains(marker)) {
                return false;
            }
        }
        boolean allStars = text.chars().allMatch(ch -> ch == '*');
        boolean allX = text.chars().allMatch(ch -> ch == 'x');
        if (allStars || allX) {
            return false;
        }
        return true;
    }

    private static Map<String, Object> finding(
        String path,
        int line,
        String kind,
        String key
    ) {
        var normalizedKey = key.strip().toLowerCase(Locale.ROOT);
        var result = new LinkedHashMap<String, Object>();
        result.put("path", path);
        result.put("line", line);
        result.put("kind", kind);
        result.put("key", normalizedKey);
        result.put("severity", "high");
        result.put(
            "fingerprint",
            fingerprint(path, line, kind, normalizedKey)
        );
        return result;
    }

    private static String fingerprint(
        String path,
        int line,
        String kind,
        String key
    ) {
        var material = path + ":" + line + ":" + kind + ":" + key;
        try {
            var digest = MessageDigest.getInstance("SHA-256")
                .digest(material.getBytes(StandardCharsets.UTF_8));
            return "secret-scan-"
                + HexFormat.of().formatHex(digest).substring(0, 24);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException(
                "SHA-256 is not available",
                exception
            );
        }
    }

    private static Map<String, Object> unreadableEntry(
        String path,
        String errorType
    ) {
        var item = new LinkedHashMap<String, Object>();
        item.put("path", path);
        item.put("error_type", errorType);
        return item;
    }

    private static String resolveKey(Path path) {
        try {
            return path.toRealPath().toString();
        } catch (IOException exception) {
            return path.toAbsolutePath().normalize().toString();
        }
    }
}
