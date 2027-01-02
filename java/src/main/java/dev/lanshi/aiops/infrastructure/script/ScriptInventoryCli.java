package dev.lanshi.aiops.infrastructure.script;

import dev.lanshi.aiops.infrastructure.execution.manifest.HostCatalogLoader;
import dev.lanshi.aiops.infrastructure.execution.manifest.ScriptManifestLoader;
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
 * CLI for read-only script inventory and manifest integrity verification.
 */
public final class ScriptInventoryCli {

    private ScriptInventoryCli() {}

    public static void main(String[] args) {
        System.exit(run(args, System.out, System.err, System.getenv()));
    }

    public static int run(
        String[] args,
        PrintStream output,
        PrintStream error,
        Map<String, String> environment
    ) {
        String manifest = nonEmpty(
            environment.get("AIOPS_SCRIPT_MANIFEST")
        );
        String policy = nonEmpty(
            environment.get("AIOPS_SCRIPT_INVENTORY_POLICY")
        );
        String catalog = nonEmpty(
            environment.get("AIOPS_HOST_CATALOG")
        );
        String machineId = nonEmpty(
            environment.get("AIOPS_MACHINE_ID")
        );
        var roots = new ArrayList<String>();
        int maxDepth = 3;
        String outputPath = null;
        for (int index = 0; index < args.length; index++) {
            var argument = args[index];
            switch (argument) {
                case "--manifest" -> {
                    if (index + 1 >= args.length) {
                        error.println("--manifest requires a value");
                        return 2;
                    }
                    manifest = args[++index];
                }
                case "--policy" -> {
                    if (index + 1 >= args.length) {
                        error.println("--policy requires a value");
                        return 2;
                    }
                    policy = args[++index];
                }
                case "--catalog" -> {
                    if (index + 1 >= args.length) {
                        error.println("--catalog requires a value");
                        return 2;
                    }
                    catalog = args[++index];
                }
                case "--machine-id" -> {
                    if (index + 1 >= args.length) {
                        error.println("--machine-id requires a value");
                        return 2;
                    }
                    machineId = args[++index];
                }
                case "--root" -> {
                    if (index + 1 >= args.length) {
                        error.println("--root requires a value");
                        return 2;
                    }
                    roots.add(args[++index]);
                }
                case "--max-depth" -> {
                    if (index + 1 >= args.length) {
                        error.println("--max-depth requires a value");
                        return 2;
                    }
                    try {
                        maxDepth = Integer.parseInt(args[++index]);
                    } catch (NumberFormatException exception) {
                        error.println("--max-depth must be an integer");
                        return 2;
                    }
                }
                case "--output" -> {
                    if (index + 1 >= args.length) {
                        error.println("--output requires a value");
                        return 2;
                    }
                    outputPath = args[++index];
                }
                default -> {
                    error.println(
                        "unrecognized arguments: " + argument
                    );
                    return 2;
                }
            }
        }
        if (roots.isEmpty()) {
            var envRoots = environment.get("AIOPS_SCRIPT_ROOTS");
            if (envRoots != null) {
                for (var part : envRoots.split(",")) {
                    var cleaned = part.strip();
                    if (!cleaned.isEmpty()) {
                        roots.add(cleaned);
                    }
                }
            }
        }
        if (roots.isEmpty() && manifest != null) {
            if (catalog != null) {
                try {
                    var loaded = HostCatalogLoader.load(
                        Path.of(catalog)
                    );
                    for (var root : loaded.roots()) {
                        roots.add(root.toString());
                    }
                } catch (RuntimeException exception) {
                    return errorJson(output, exception);
                }
            } else {
                try {
                    var loadedRoots = ScriptManifestLoader.loadRoots(
                        Path.of(manifest)
                    );
                    for (var root : loadedRoots) {
                        roots.add(root.toString());
                    }
                } catch (RuntimeException exception) {
                    return errorJson(output, exception);
                }
            }
        } else if (roots.isEmpty() && catalog != null) {
            try {
                var loaded = HostCatalogLoader.load(Path.of(catalog));
                for (var root : loaded.roots()) {
                    roots.add(root.toString());
                }
            } catch (RuntimeException exception) {
                return errorJson(output, exception);
            }
        }
        if (roots.isEmpty()) {
            error.println(
                "error: at least one --root, AIOPS_SCRIPT_ROOTS or manifest roots is required"
            );
            return 2;
        }
        if (maxDepth < 0) {
            error.println("error: --max-depth must be >= 0");
            return 2;
        }
        Map<String, Object> inventory;
        try {
            var options = new ScriptInventoryOptions(
                roots.stream().map(Path::of).toList(),
                catalog != null ? null : pathOrNull(manifest),
                catalog != null ? null : pathOrNull(policy),
                pathOrNull(catalog),
                machineId,
                maxDepth
            );
            inventory = new ScriptInventoryScanner().build(options);
        } catch (RuntimeException exception) {
            return errorJson(output, exception);
        }
        var codec = new JsonCodec(JsonMapper.builder().build());
        var rendered = codec.write(inventory) + "\n";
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
                return errorJson(output, exception);
            }
        }
        output.print(rendered);
        output.flush();
        return Boolean.TRUE.equals(inventory.get("ok")) ? 0 : 1;
    }

    private static int errorJson(
        PrintStream output,
        Exception exception
    ) {
        var codec = new JsonCodec(JsonMapper.builder().build());
        var body = new LinkedHashMap<String, Object>();
        body.put("ok", false);
        body.put(
            "error",
            exception.getMessage() == null
                ? exception.getClass().getSimpleName()
                : exception.getMessage()
        );
        output.println(codec.write(body));
        output.flush();
        return 2;
    }

    private static Path pathOrNull(String value) {
        return value == null || value.isBlank()
            ? null
            : Path.of(value);
    }

    private static String nonEmpty(String value) {
        return value == null || value.isEmpty() ? null : value;
    }
}
