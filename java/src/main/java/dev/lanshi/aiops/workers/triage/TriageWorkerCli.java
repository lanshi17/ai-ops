package dev.lanshi.aiops.workers.triage;

import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import dev.lanshi.aiops.infrastructure.security.Redactor;
import java.io.PrintStream;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import tools.jackson.databind.json.JsonMapper;

/**
 * CLI entrypoint for the auto-triage worker.
 */
public final class TriageWorkerCli {

    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );

    private record Options(
        boolean once,
        Double interval,
        Integer maxAge,
        String stateDb
    ) {}

    public interface StopEvent {

        boolean isSet();

        boolean waitFor(double seconds);
    }

    private TriageWorkerCli() {}

    public static void main(String[] args) {
        System.exit(
            run(
                args,
                System.getenv(),
                System.out,
                System.err,
                TriageWorker::fromSettings,
                null
            )
        );
    }

    public static int run(
        String[] args,
        Map<String, String> environment,
        PrintStream output,
        PrintStream error,
        Function<Settings, TriageWorker> factory,
        StopEvent stopEvent
    ) {
        Options options;
        try {
            options = parseArgs(args);
        } catch (IllegalArgumentException exception) {
            writeConfigError(error, exception.getMessage());
            return 2;
        }
        var env = new LinkedHashMap<String, String>(
            environment == null ? Map.of() : environment
        );
        if (options.interval() != null) {
            env.put(
                "AIOPS_TRIAGE_POLL_INTERVAL_SECONDS",
                String.valueOf(Math.max(0.5, options.interval()))
            );
        }
        if (options.maxAge() != null) {
            env.put(
                "AIOPS_TRIAGE_MAX_AGE_SECONDS",
                String.valueOf(Math.max(60, options.maxAge()))
            );
        }
        if (options.stateDb() != null) {
            env.put("AIOPS_TRIAGE_STATE_DB", options.stateDb());
        }
        var settings = Settings.fromEnv(env);
        TriageWorker worker;
        try {
            worker = factory.apply(settings);
        } catch (IllegalArgumentException exception) {
            writeConfigError(error, exception.getMessage());
            return 2;
        }
        try {
            if (options.once()) {
                runCycle(worker, output, settings);
                return 0;
            }
            var stop = stopEvent;
            if (stop == null) {
                var latch = new LatchStopEvent();
                Runtime.getRuntime().addShutdownHook(
                    new Thread(latch::stop)
                );
                stop = latch;
            }
            while (!stop.isSet()) {
                try {
                    runCycle(worker, output, settings);
                } catch (RuntimeException exception) {
                    writeCycleError(error, exception);
                }
                if (
                    stop.waitFor(
                        settings.triagePollIntervalSeconds()
                    )
                ) {
                    break;
                }
            }
            return 0;
        } finally {
            worker.close();
        }
    }

    private static void runCycle(
        TriageWorker worker,
        PrintStream output,
        Settings settings
    ) {
        var summary = worker.pollOnce(null);
        var body = new LinkedHashMap<String, Object>();
        body.put("event", "triage_cycle");
        body.putAll(summary);
        var rendered = CODEC.write(body);
        var token = settings.apiToken();
        if (token != null && !token.isEmpty()) {
            rendered = rendered.replace(token, "[REDACTED]");
        }
        output.println(rendered);
        output.flush();
    }

    private static Options parseArgs(String[] args) {
        boolean once = false;
        Double interval = null;
        Integer maxAge = null;
        String stateDb = null;
        for (int index = 0; index < args.length; index++) {
            var argument = args[index];
            if ("--once".equals(argument)) {
                once = true;
                continue;
            }
            String name = argument;
            String value = null;
            int equals = argument.indexOf('=');
            if (equals > 2 && argument.startsWith("--")) {
                name = argument.substring(0, equals);
                value = argument.substring(equals + 1);
            }
            if (
                !name.equals("--interval")
                    && !name.equals("--max-age")
                    && !name.equals("--state-db")
            ) {
                throw new IllegalArgumentException(
                    "unrecognized arguments: " + argument
                );
            }
            if (value == null) {
                if (
                    index + 1 >= args.length
                        || args[index + 1].startsWith("--")
                ) {
                    throw new IllegalArgumentException(
                        "argument " + name
                            + ": expected one argument"
                    );
                }
                value = args[++index];
            }
            switch (name) {
                case "--interval" -> {
                    try {
                        interval = Double.parseDouble(value.strip());
                    } catch (NumberFormatException exception) {
                        throw new IllegalArgumentException(
                            "argument --interval: invalid float value: "
                                + value
                        );
                    }
                }
                case "--max-age" -> {
                    try {
                        maxAge = Integer.parseInt(value.strip());
                    } catch (NumberFormatException exception) {
                        throw new IllegalArgumentException(
                            "argument --max-age: invalid int value: "
                                + value
                        );
                    }
                }
                case "--state-db" -> stateDb = value;
                default -> throw new IllegalArgumentException(
                    "unrecognized arguments: " + argument
                );
            }
        }
        return new Options(once, interval, maxAge, stateDb);
    }

    private static void writeConfigError(
        PrintStream error,
        String message
    ) {
        var body = new LinkedHashMap<String, Object>();
        body.put("event", "triage_config_error");
        body.put(
            "error",
            Redactor.redactText(
                message == null ? "" : message,
                300
            )
        );
        error.println(CODEC.write(body));
        error.flush();
    }

    private static void writeCycleError(
        PrintStream error,
        RuntimeException exception
    ) {
        var body = new LinkedHashMap<String, Object>();
        body.put("event", "triage_cycle_error");
        body.put(
            "error",
            Redactor.redactText(
                exception.getClass().getSimpleName() + ": "
                    + (exception.getMessage() == null
                        ? ""
                        : exception.getMessage()),
                300
            )
        );
        error.println(CODEC.write(body));
        error.flush();
    }

    private static final class LatchStopEvent implements StopEvent {

        private final CountDownLatch latch = new CountDownLatch(1);

        void stop() {
            latch.countDown();
        }

        @Override
        public boolean isSet() {
            return latch.getCount() == 0;
        }

        @Override
        public boolean waitFor(double seconds) {
            if (seconds <= 0) {
                return isSet();
            }
            try {
                return latch.await(
                    Math.max(
                        1L,
                        (long) Math.ceil(
                            seconds * 1_000_000_000.0
                        )
                    ),
                    TimeUnit.NANOSECONDS
                );
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
                return true;
            }
        }
    }
}
