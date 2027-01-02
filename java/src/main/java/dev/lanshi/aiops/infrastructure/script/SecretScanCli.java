package dev.lanshi.aiops.infrastructure.script;

import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import tools.jackson.databind.json.JsonMapper;

/**
 * CLI for masked secret scanning over inventory JSON or script roots.
 */
public final class SecretScanCli {

    private static final int EXIT_OK = 0;
    private static final int EXIT_FINDINGS = 1;
    private static final int EXIT_USAGE = 2;
    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );

    private SecretScanCli() {}

    public static void main(String[] args) {
        System.exit(run(args, System.out));
    }

    public static int run(String[] args, PrintStream output) {
        String inventory = null;
        var roots = new ArrayList<Path>();
        int maxDepth = 3;
        String outputPath = null;
        for (int index = 0; index < args.length; index++) {
            var argument = args[index];
            switch (argument) {
                case "--inventory" -> {
                    if (index + 1 >= args.length) {
                        return fail(
                            output,
                            "--inventory requires a value"
                        );
                    }
                    inventory = args[++index];
                }
                case "--root" -> {
                    if (index + 1 >= args.length) {
                        return fail(
                            output,
                            "--root requires a value"
                        );
                    }
                    roots.add(Path.of(args[++index]));
                }
                case "--max-depth" -> {
                    if (index + 1 >= args.length) {
                        return fail(
                            output,
                            "--max-depth requires a value"
                        );
                    }
                    try {
                        maxDepth = Integer.parseInt(args[++index]);
                    } catch (NumberFormatException exception) {
                        return fail(
                            output,
                            "--max-depth must be an integer"
                        );
                    }
                }
                case "--output" -> {
                    if (index + 1 >= args.length) {
                        return fail(
                            output,
                            "--output requires a value"
                        );
                    }
                    outputPath = args[++index];
                }
                default -> {
                    return fail(
                        output,
                        "unrecognized arguments: " + argument
                    );
                }
            }
        }
        if (inventory == null && roots.isEmpty()) {
            return fail(
                output,
                "--inventory or --root is required"
            );
        }
        if (maxDepth < 0) {
            return fail(output, "--max-depth must be >= 0");
        }
        var scanner = new SecretScanner();
        var paths = new ArrayList<Path>();
        try {
            if (inventory != null) {
                paths.addAll(
                    scanner.pathsFromInventoryFile(Path.of(inventory))
                );
            }
            if (!roots.isEmpty()) {
                var report = new ScriptInventoryScanner().build(
                    new ScriptInventoryOptions(
                        roots,
                        null,
                        null,
                        null,
                        null,
                        maxDepth
                    )
                );
                if (report.get("scripts") instanceof List<?> entries) {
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
        } catch (RuntimeException exception) {
            return fail(
                output,
                exception.getMessage() == null
                    ? exception.getClass().getSimpleName()
                    : exception.getMessage()
            );
        }
        var report = scanner.scanPaths(paths);
        var rendered = CODEC.write(report) + "\n";
        if (outputPath != null) {
            try {
                var target = Path.of(outputPath);
                if (target.getParent() != null) {
                    Files.createDirectories(target.getParent());
                }
                Files.writeString(
                    target,
                    rendered,
                    StandardCharsets.UTF_8
                );
            } catch (IOException | RuntimeException exception) {
                return fail(
                    output,
                    exception.getMessage() == null
                        ? exception.getClass().getSimpleName()
                        : exception.getMessage()
                );
            }
        }
        output.print(rendered);
        output.flush();
        return Boolean.TRUE.equals(report.get("ok"))
            ? EXIT_OK
            : EXIT_FINDINGS;
    }

    private static int fail(PrintStream output, String message) {
        var body = new LinkedHashMap<String, Object>();
        body.put("ok", false);
        body.put("error", message);
        output.println(CODEC.write(body));
        output.flush();
        return EXIT_USAGE;
    }
}
