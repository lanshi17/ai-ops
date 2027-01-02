package dev.lanshi.aiops.infrastructure.execution.manifest;

import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Map;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Expands manifest path placeholders without invoking a shell.
 */
public final class ScriptPathExpander {

    private static final Pattern ENV_PATTERN = Pattern.compile(
        "\\$\\{(?<braced>[A-Za-z_][A-Za-z0-9_]*)(?::-(?<default>[^}]*))?\\}"
            + "|\\$(?<plain>[A-Za-z_][A-Za-z0-9_]*)"
    );

    private ScriptPathExpander() {}

    public static Path expandPath(Object value, Path baseDir) {
        return expandPath(value, baseDir, System.getenv());
    }

    public static Path expandPath(
        Object value,
        Path baseDir,
        Map<String, String> environment
    ) {
        if (!(value instanceof String raw) || raw.isBlank()) {
            throw new ScriptManifestException(
                "script path must be a non-empty string"
            );
        }
        var unresolved = new ArrayList<String>();
        var matcher = ENV_PATTERN.matcher(raw);
        var expanded = new StringBuilder();
        while (matcher.find()) {
            var name = matcher.group("braced") != null
                ? matcher.group("braced")
                : matcher.group("plain");
            var resolved = environment.get(name);
            String replacement;
            if (resolved != null && !resolved.isEmpty()) {
                replacement = resolved;
            } else {
                var defaultValue = matcher.group("default");
                if (defaultValue != null) {
                    replacement = defaultValue;
                } else {
                    unresolved.add(name);
                    replacement = matcher.group(0);
                }
            }
            matcher.appendReplacement(
                expanded,
                Matcher.quoteReplacement(replacement)
            );
        }
        matcher.appendTail(expanded);
        if (!unresolved.isEmpty()) {
            var names = String.join(", ", new TreeSet<>(unresolved));
            throw new ScriptManifestException(
                "unresolved environment variable(s) in script path: " + names
            );
        }
        String expandedText = expandUser(expanded.toString());
        try {
            var path = Path.of(expandedText);
            if (!path.isAbsolute()) {
                var base = baseDir == null
                    ? Path.of("").toAbsolutePath()
                    : baseDir;
                path = base.resolve(path);
            }
            return path.toAbsolutePath().normalize();
        } catch (InvalidPathException exception) {
            throw new ScriptManifestException(
                "script path is invalid: " + expandedText,
                exception
            );
        }
    }

    public static Path expandUserPath(Path path) {
        try {
            return Path.of(expandUser(path.toString()));
        } catch (InvalidPathException exception) {
            throw new ScriptManifestException(
                "script path is invalid: " + path,
                exception
            );
        }
    }

    public static String expandUser(String value) {
        if (!value.startsWith("~")) {
            return value;
        }
        var home = System.getProperty("user.home");
        if (home == null || home.isEmpty()) {
            return value;
        }
        if (value.equals("~")) {
            return home;
        }
        if (value.startsWith("~/")) {
            return home + value.substring(1);
        }
        return value;
    }
}
