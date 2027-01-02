package dev.lanshi.aiops.infrastructure.execution.action_wrapper;

import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.cfg.DateTimeFeature;
import tools.jackson.databind.json.JsonMapper;

/**
 * Action Wrapper CLI compatible with the Python __main__ entry point:
 * --input, --validate-only and --list-actions return one JSON document and
 * stable Action exit codes.
 */
public final class ActionWrapperCli {

    private ActionWrapperCli() {}

    public static void main(String[] args) {
        var code = run(
            args,
            System.in,
            System.out,
            System.err,
            Settings.fromEnvironment()
        );
        System.exit(code);
    }

    public static int run(
        String[] args,
        InputStream input,
        PrintStream output,
        PrintStream error,
        Settings settings
    ) {
        String inputPath = null;
        boolean listActions = false;
        boolean validateOnly = false;
        for (int index = 0; index < args.length; index++) {
            var argument = args[index];
            if ("--list-actions".equals(argument)) {
                listActions = true;
            } else if ("--validate-only".equals(argument)) {
                validateOnly = true;
            } else if ("--input".equals(argument)) {
                if (index + 1 >= args.length) {
                    error.println("--input requires a value");
                    return 2;
                }
                inputPath = args[++index];
            } else if (argument.startsWith("--input=")) {
                inputPath = argument.substring("--input=".length());
            } else {
                error.println("unrecognized arguments: " + argument);
                return 2;
            }
        }
        if (listActions && validateOnly) {
            error.println(
                "argument --validate-only: not allowed with argument --list-actions"
            );
            return 2;
        }
        var codec = codec();
        if (listActions) {
            try (var wrapper = new ActionWrapper(settings, null)) {
                output.println(formatSingleJson(wrapper.catalog(), codec));
            }
            return 0;
        }
        String raw;
        if (inputPath != null) {
            try {
                raw = Files.readString(
                    Path.of(inputPath),
                    StandardCharsets.UTF_8
                );
            } catch (IOException | RuntimeException exception) {
                var failureOutput = new LinkedHashMap<String, Object>();
                failureOutput.put("success", false);
                failureOutput.put("incident_id", "");
                failureOutput.put("action", "");
                failureOutput.put("target", "");
                failureOutput.put("result", new LinkedHashMap<>());
                var errorBody = new LinkedHashMap<String, Object>();
                errorBody.put("code", "VALIDATION_ERROR");
                errorBody.put(
                    "message",
                    "Unable to read input file"
                );
                failureOutput.put("error", errorBody);
                failureOutput.put("duration_ms", 0);
                output.println(formatSingleJson(failureOutput, codec));
                return 2;
            }
        } else {
            try {
                raw = new String(
                    input.readAllBytes(),
                    StandardCharsets.UTF_8
                );
            } catch (IOException exception) {
                error.println("unable to read stdin");
                return 2;
            }
        }
        if (validateOnly) {
            var preflight = new ActionPreflight(settings, codec);
            var result = preflight.validateStdin(raw);
            output.println(formatSingleJson(result.output(), codec));
            return result.exitCode();
        }
        try (var wrapper = new ActionWrapper(settings, null)) {
            var result = wrapper.executeStdin(raw);
            output.println(formatSingleJson(result.output(), codec));
            return result.exitCode();
        }
    }

    private static JsonCodec codec() {
        var mapper = JsonMapper.builder()
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .disable(DateTimeFeature.WRITE_DATES_AS_TIMESTAMPS)
            .build();
        return new JsonCodec(mapper);
    }

    private static String formatSingleJson(
        Object value,
        JsonCodec codec
    ) {
        return codec.write(value);
    }
}
