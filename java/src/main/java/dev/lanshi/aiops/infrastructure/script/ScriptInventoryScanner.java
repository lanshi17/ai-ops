package dev.lanshi.aiops.infrastructure.script;

import dev.lanshi.aiops.infrastructure.execution.manifest.FileHashes;
import dev.lanshi.aiops.infrastructure.execution.manifest.HostCatalog;
import dev.lanshi.aiops.infrastructure.execution.manifest.HostCatalogLoader;
import dev.lanshi.aiops.infrastructure.execution.manifest.ScriptManifestLoader;
import dev.lanshi.aiops.infrastructure.execution.manifest.ScriptPathExpander;
import dev.lanshi.aiops.infrastructure.execution.runners.RunnerSupport;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Read-only scanner and integrity verifier for operational scripts. Never
 * executes discovered scripts.
 */
public final class ScriptInventoryScanner {

    public static final Set<String> SCRIPT_SUFFIXES = Set.of(
        ".sh",
        ".bash",
        ".zsh",
        ".py",
        ".mjs"
    );
    public static final Set<String> EXCLUDED_DIR_NAMES = Set.of(
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        "node_modules",
        ".venv",
        "venv",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".gauntlet",
        ".ai-ops-log",
        ".logs",
        ".cache",
        "tests",
        "test",
        "vendor"
    );
    private static final DateTimeFormatter GENERATED_AT =
        DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'")
            .withZone(ZoneOffset.UTC);

    @FunctionalInterface
    public interface PathHasher {

        String sha256(Path path) throws IOException;
    }

    private final PathHasher hasher;

    public ScriptInventoryScanner() {
        this(FileHashes::sha256);
    }

    public ScriptInventoryScanner(PathHasher hasher) {
        this.hasher = hasher;
    }

    public Map<String, Object> build(ScriptInventoryOptions options) {
        Map<String, dev.lanshi.aiops.infrastructure.execution.manifest.ManifestScript>
            manifestEntries = Map.of();
        String resolvedManifestPath = null;
        String resolvedPolicyPath = null;
        List<InventoryPolicyRule> policyRules = List.of();
        if (options.catalogPath() != null) {
            var catalog = HostCatalogLoader.load(options.catalogPath());
            resolvedManifestPath = catalog.sourcePath().toString();
            resolvedPolicyPath = catalog.sourcePath().toString();
            manifestEntries = catalog.actions();
            policyRules = catalog.ignored().stream()
                .map(rule -> new InventoryPolicyRule(
                    rule.pattern(),
                    rule.category(),
                    rule.reason()
                ))
                .toList();
        } else if (options.manifestPath() != null) {
            var loaded = ScriptManifestLoader.load(
                options.manifestPath()
            );
            resolvedManifestPath = loaded.path().toString();
            manifestEntries = loaded.scripts();
        }
        if (
            options.policyPath() != null
                && options.catalogPath() == null
        ) {
            var policy = InventoryPolicyLoader.load(
                options.policyPath()
            );
            resolvedPolicyPath = policy.sourcePath().toString();
            policyRules = policy.rules();
        }
        var manifestResults = new ArrayList<Map<String, Object>>();
        var manifestByPath = new LinkedHashMap<
            String,
            Map<String, Object>
        >();
        int manifestFailures = 0;
        for (var entry : manifestEntries.entrySet()) {
            var script = entry.getValue();
            var path = script.scriptPath();
            var result = new LinkedHashMap<String, Object>();
            result.put("action", entry.getKey());
            result.put("reference", script.reference());
            result.put("source", script.source());
            result.put("category", script.category());
            result.put("path", path.toString());
            result.put("expected_sha256", script.sha256());
            result.put("actual_sha256", null);
            result.put("status", "missing");
            if (Files.isRegularFile(path)) {
                try {
                    var actual = hasher.sha256(path);
                    result.put("actual_sha256", actual);
                    if (script.sha256() == null) {
                        result.put("status", "unverified");
                    } else if (actual.equals(script.sha256())) {
                        result.put("status", "ok");
                    } else {
                        result.put("status", "drift");
                    }
                } catch (IOException exception) {
                    result.put("status", "unreadable");
                }
            }
            var status = String.valueOf(result.get("status"));
            if (!"ok".equals(status) && !"unverified".equals(status)) {
                manifestFailures++;
            }
            manifestResults.add(result);
            manifestByPath.put(path.toString(), result);
        }

        var scanned = new ArrayList<Map<String, Object>>();
        var unreadable = new ArrayList<Map<String, Object>>();
        var seenPaths = new HashSet<String>();
        var resolvedRoots = new ArrayList<String>();
        for (var rawRoot : options.roots()) {
            var root = resolveRoot(rawRoot);
            resolvedRoots.add(root.toString());
            var candidates = new ArrayList<Path>();
            iterCandidates(root, options.maxDepth(), candidates);
            for (var candidate : candidates) {
                var resolved = resolvePath(candidate);
                if (!seenPaths.add(resolved)) {
                    continue;
                }
                try {
                    var digest = hasher.sha256(candidate);
                    long size = Files.size(candidate);
                    var item = new LinkedHashMap<String, Object>();
                    item.put("path", resolved);
                    item.put("size", size);
                    item.put("sha256", digest);
                    item.put("executable", Files.isExecutable(candidate));
                    scanned.add(item);
                } catch (IOException exception) {
                    var entry = new LinkedHashMap<String, Object>();
                    entry.put("path", resolved);
                    entry.put(
                        "error",
                        exception.getClass().getSimpleName()
                    );
                    var policyMatch = matchPolicy(
                        resolved,
                        policyRules
                    );
                    if (policyMatch != null) {
                        entry.put(
                            "policy_category",
                            policyMatch.category()
                        );
                        entry.put(
                            "policy_reason",
                            policyMatch.reason()
                        );
                    }
                    unreadable.add(entry);
                }
            }
        }

        var byDigest = new LinkedHashMap<
            String,
            List<Map<String, Object>>
        >();
        for (var item : scanned) {
            var digest = String.valueOf(item.get("sha256"));
            byDigest.computeIfAbsent(
                digest,
                key -> new ArrayList<>()
            ).add(item);
        }
        for (var item : scanned) {
            var path = String.valueOf(item.get("path"));
            var manifestItem = manifestByPath.get(path);
            if (manifestItem != null) {
                item.put("managed_action", manifestItem.get("action"));
                item.put(
                    "manifest_status",
                    manifestItem.get("status")
                );
                var manifestStatus = String.valueOf(
                    manifestItem.get("status")
                );
                item.put(
                    "status",
                    switch (manifestStatus) {
                        case "ok" -> "managed";
                        case "drift" -> "managed_drift";
                        case "unverified" -> "managed_unverified";
                        default -> "managed_invalid";
                    }
                );
            } else {
                var policyMatch = matchPolicy(path, policyRules);
                if (policyMatch != null) {
                    item.put("status", "ignored");
                    item.put("policy_category", policyMatch.category());
                    item.put("policy_reason", policyMatch.reason());
                } else if (
                    byDigest.get(String.valueOf(item.get("sha256")))
                        .size() > 1
                ) {
                    item.put("status", "duplicate");
                } else {
                    item.put("status", "unmanaged");
                }
            }
            item.put(
                "duplicate_count",
                byDigest.get(String.valueOf(item.get("sha256"))).size()
            );
        }

        var classifiedByPath = new LinkedHashMap<
            String,
            Map<String, Object>
        >();
        for (var item : scanned) {
            classifiedByPath.put(String.valueOf(item.get("path")), item);
        }
        var duplicateGroups = new ArrayList<Map<String, Object>>();
        int unreviewedDuplicateGroups = 0;
        for (var digestEntry : new TreeMap<>(byDigest).entrySet()) {
            var entries = digestEntry.getValue();
            if (entries.size() <= 1) {
                continue;
            }
            var paths = new ArrayList<String>();
            for (var item : entries) {
                paths.add(String.valueOf(item.get("path")));
            }
            paths.sort(Comparator.naturalOrder());
            var managedPaths = new ArrayList<String>();
            var dispositionedPaths =
                new ArrayList<Map<String, Object>>();
            var unreviewedPaths = new ArrayList<String>();
            for (var path : paths) {
                var item = classifiedByPath.get(path);
                var status = String.valueOf(item.get("status"));
                if ("managed".equals(status)) {
                    managedPaths.add(path);
                } else if ("duplicate".equals(status)) {
                    unreviewedPaths.add(path);
                } else {
                    var disposition = new LinkedHashMap<
                        String,
                        Object
                    >();
                    disposition.put("path", path);
                    disposition.put("status", status);
                    disposition.put(
                        "policy_category",
                        item.get("policy_category")
                    );
                    dispositionedPaths.add(disposition);
                }
            }
            if (!unreviewedPaths.isEmpty()) {
                unreviewedDuplicateGroups++;
            }
            var group = new LinkedHashMap<String, Object>();
            group.put("sha256", digestEntry.getKey());
            group.put("paths", List.copyOf(paths));
            group.put("managed_paths", List.copyOf(managedPaths));
            group.put(
                "dispositioned_paths",
                List.copyOf(dispositionedPaths)
            );
            group.put(
                "unreviewed_paths",
                List.copyOf(unreviewedPaths)
            );
            duplicateGroups.add(group);
        }

        var counts = new LinkedHashMap<String, Object>();
        counts.put("scanned", scanned.size());
        counts.put("managed", countStatus(scanned, "managed"));
        counts.put(
            "managed_drift",
            countStatus(scanned, "managed_drift")
        );
        counts.put(
            "managed_unverified",
            countStatus(scanned, "managed_unverified")
        );
        counts.put("duplicate", countStatus(scanned, "duplicate"));
        counts.put("ignored", countStatus(scanned, "ignored"));
        counts.put("unmanaged", countStatus(scanned, "unmanaged"));
        counts.put("unreadable", unreadable.size());
        counts.put("duplicate_groups", duplicateGroups.size());
        counts.put(
            "unreviewed_duplicate_groups",
            unreviewedDuplicateGroups
        );
        counts.put(
            "manifest_ok",
            countManifestStatus(manifestResults, "ok")
        );
        counts.put(
            "manifest_unverified",
            countManifestStatus(manifestResults, "unverified")
        );
        counts.put(
            "manifest_drift",
            countManifestStatus(manifestResults, "drift")
        );
        counts.put(
            "manifest_missing",
            countManifestStatus(manifestResults, "missing")
        );
        counts.put(
            "manifest_unreadable",
            countManifestStatus(manifestResults, "unreadable")
        );

        var policyCategories = new TreeMap<String, Integer>();
        for (var item : scanned) {
            if (!"ignored".equals(item.get("status"))) {
                continue;
            }
            var category = item.get("policy_category") instanceof String text
                ? text
                : "ignored";
            policyCategories.merge(category, 1, Integer::sum);
        }
        var unreadablePolicyCategories =
            new TreeMap<String, Integer>();
        for (var item : unreadable) {
            if (item.get("policy_category") instanceof String category) {
                unreadablePolicyCategories.merge(
                    category,
                    1,
                    Integer::sum
                );
            }
        }
        scanned.sort(
            Comparator.comparing(item ->
                String.valueOf(item.get("path"))
            )
        );
        unreadable.sort(
            Comparator.comparing(item ->
                String.valueOf(item.get("path"))
            )
        );
        var report = new LinkedHashMap<String, Object>();
        report.put("schema_version", 1);
        report.put("machine_id", options.machineId());
        report.put(
            "generated_at",
            GENERATED_AT.format(Instant.now())
        );
        report.put("manifest", resolvedManifestPath);
        report.put("policy", resolvedPolicyPath);
        report.put("policy_rule_count", policyRules.size());
        report.put("roots", List.copyOf(resolvedRoots));
        report.put("counts", counts);
        report.put("policy_categories", policyCategories);
        report.put(
            "unreadable_policy_categories",
            unreadablePolicyCategories
        );
        report.put(
            "manifest_scripts",
            List.copyOf(manifestResults)
        );
        report.put(
            "duplicate_groups",
            List.copyOf(duplicateGroups)
        );
        report.put("scripts", List.copyOf(scanned));
        report.put("unreadable", List.copyOf(unreadable));
        report.put("ok", manifestFailures == 0);
        return report;
    }

    private Path resolveRoot(Path rawRoot) {
        return ScriptPathExpander.expandPath(
            rawRoot == null ? null : rawRoot.toString(),
            null
        );
    }

    private static String resolvePath(Path path) {
        try {
            return path.toRealPath().toString();
        } catch (IOException exception) {
            return path.toAbsolutePath().normalize().toString();
        }
    }

    private static void iterCandidates(
        Path root,
        int maxDepth,
        List<Path> candidates
    ) {
        if (Files.isRegularFile(root)) {
            if (isCandidate(root)) {
                candidates.add(root);
            }
            return;
        }
        if (!Files.isDirectory(root)) {
            throw new ScriptInventoryException(
                "script root does not exist: " + root
            );
        }
        walk(root, root, 0, maxDepth, candidates);
    }

    private static void walk(
        Path root,
        Path current,
        int depth,
        int maxDepth,
        List<Path> candidates
    ) {
        var files = new ArrayList<Path>();
        var directories = new ArrayList<Path>();
        try (var stream = Files.list(current)) {
            stream.forEach(path -> {
                if (Files.isDirectory(path)) {
                    directories.add(path);
                } else {
                    files.add(path);
                }
            });
        } catch (IOException exception) {
            throw new ScriptInventoryException(
                "unable to traverse script root: " + current,
                exception
            );
        }
        files.sort(
            Comparator.comparing(path ->
                path.getFileName().toString()
            )
        );
        for (var file : files) {
            if (
                Files.isSymbolicLink(file)
                    || !Files.isRegularFile(file)
            ) {
                continue;
            }
            if (isCandidate(file)) {
                candidates.add(file);
            }
        }
        if (depth >= maxDepth) {
            return;
        }
        directories.sort(
            Comparator.comparing(path ->
                path.getFileName().toString()
            )
        );
        for (var directory : directories) {
            var name = directory.getFileName().toString();
            if (
                name.startsWith(".")
                    || EXCLUDED_DIR_NAMES.contains(name)
                    || Files.isSymbolicLink(directory)
            ) {
                continue;
            }
            walk(root, directory, depth + 1, maxDepth, candidates);
        }
    }

    private static boolean isCandidate(Path path) {
        var name = path.getFileName().toString();
        int dot = name.lastIndexOf('.');
        var suffix = dot >= 0
            ? name.substring(dot).toLowerCase(Locale.ROOT)
            : "";
        if (SCRIPT_SUFFIXES.contains(suffix)) {
            return true;
        }
        if (!suffix.isEmpty() || !Files.isExecutable(path)) {
            return false;
        }
        try (var input = Files.newInputStream(path)) {
            var header = input.readNBytes(2);
            return header.length == 2
                && header[0] == '#'
                && header[1] == '!';
        } catch (IOException exception) {
            return false;
        }
    }

    private static void throwIfMissing(
        Path path,
        RuntimeException exception
    ) {
        throw exception;
    }

    private static InventoryPolicyRule matchPolicy(
        String path,
        List<InventoryPolicyRule> rules
    ) {
        for (var rule : rules) {
            if (RunnerSupport.fnmatchCase(path, rule.pattern())) {
                return rule;
            }
        }
        return null;
    }

    private static int countStatus(
        List<Map<String, Object>> items,
        String status
    ) {
        return (int) items.stream()
            .filter(item -> status.equals(item.get("status")))
            .count();
    }

    private static int countManifestStatus(
        List<Map<String, Object>> items,
        String status
    ) {
        return (int) items.stream()
            .filter(item -> status.equals(item.get("status")))
            .count();
    }
}
