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
 * CLI for auditing systemd/cron runtime script references.
 */
public final class RuntimeBindingCli {

    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );

    private RuntimeBindingCli() {}

    public static void main(String[] args) {
        System.exit(run(args, System.out, System.err, System.getenv()));
    }

    public static int run(
        String[] args,
        PrintStream output,
        PrintStream error,
        Map<String, String> environment
    ) {
        String inventory = nonEmpty(
            environment.get("AIOPS_SCRIPT_INVENTORY_PATH")
        );
        var unitDirs = new ArrayList<Path>();
        var cronDirs = new ArrayList<Path>();
        String outputPath = null;
        for (int index = 0; index < args.length; index++) {
            var argument = args[index];
            switch (argument) {
                case "--inventory" -> {
                    if (index + 1 >= args.length) {
                        error.println("--inventory requires a value");
                        return 2;
                    }
                    inventory = args[++index];
                }
                case "--unit-dir" -> {
                    if (index + 1 >= args.length) {
                        error.println("--unit-dir requires a value");
                        return 2;
                    }
                    unitDirs.add(Path.of(args[++index]));
                }
                case "--cron-dir" -> {
                    if (index + 1 >= args.length) {
                        error.println("--cron-dir requires a value");
                        return 2;
                    }
                    cronDirs.add(Path.of(args[++index]));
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
        if (inventory == null) {
            error.println(
                "error: --inventory or AIOPS_SCRIPT_INVENTORY_PATH is required"
            );
            return 2;
        }
        Map<String, Object> report;
        try {
            report = new RuntimeBindingAuditor().audit(
                Path.of(inventory),
                unitDirs.isEmpty() ? null : unitDirs,
                cronDirs.isEmpty() ? null : cronDirs
            );
        } catch (RuntimeException exception) {
            var body = new LinkedHashMap<String, Object>();
            body.put("ok", false);
            body.put(
                "error",
                exception.getMessage() == null
                    ? exception.getClass().getSimpleName()
                    : exception.getMessage()
            );
            output.println(CODEC.write(body));
            output.flush();
            return 2;
        }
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
                var body = new LinkedHashMap<String, Object>();
                body.put("ok", false);
                body.put(
                    "error",
                    exception.getMessage() == null
                        ? exception.getClass().getSimpleName()
                        : exception.getMessage()
                );
                output.println(CODEC.write(body));
                output.flush();
                return 2;
            }
        }
        output.print(rendered);
        output.flush();
        return Boolean.TRUE.equals(report.get("ok")) ? 0 : 1;
    }

    private static String nonEmpty(String value) {
        return value == null || value.isEmpty() ? null : value;
    }
}
