package dev.lanshi.aiops.workers.monitoring;

import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import dev.lanshi.aiops.infrastructure.security.Redactor;
import java.io.PrintStream;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import tools.jackson.databind.json.JsonMapper;

/**
 * CLI entrypoint for the read-only monitoring collector.
 */
public final class MonitoringCollectorCli {

    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );

    private MonitoringCollectorCli() {}

    public static void main(String[] args) {
        var environment = System.getenv();
        System.exit(
            run(
                args,
                environment,
                System.out,
                System.err,
                defaultCollector(System.out, environment)
            )
        );
    }

    public static MonitoringCollector defaultCollector(
        PrintStream output,
        Map<String, String> environment
    ) {
        return new MonitoringCollector(
            output,
            environment,
            (machine, timeout, env, now) ->
                MonitoringInfrastructure.collectResources(
                    machine,
                    timeout,
                    env,
                    null,
                    now
                ),
            (machine, timeout, windowDays, env, now) ->
                MonitoringInfrastructure.collectNetworkAttacks(
                    machine,
                    timeout,
                    windowDays,
                    env,
                    null,
                    now
                ),
            new MonitorUploaderClient()
        );
    }

    public static int run(
        String[] args,
        Map<String, String> environment,
        PrintStream output,
        PrintStream error,
        MonitoringCollector collector
    ) {
        MonitorConfigLoader.Loaded loaded;
        try {
            loaded = MonitorConfigLoader.load(args, environment);
        } catch (MonitorConfigException exception) {
            var detail = new LinkedHashMap<String, Object>();
            detail.put("code", "CONFIG_ERROR");
            detail.put(
                "message",
                Redactor.redactText(exception.getMessage(), 300)
            );
            var body = new LinkedHashMap<String, Object>();
            body.put("event", "monitor_error");
            body.put("ok", false);
            body.put("error", detail);
            output.println(CODEC.write(body));
            output.flush();
            return MonitoringCollector.EXIT_USAGE;
        }
        if (loaded.once()) {
            return collector.runOnce(loaded.config(), null);
        }
        var stop = new LatchStopEvent();
        Runtime.getRuntime().addShutdownHook(new Thread(stop::stop));
        return collector.runDaemon(
            loaded.config(),
            stop,
            () -> System.nanoTime() / 1_000_000_000.0
        );
    }

    private static final class LatchStopEvent
        implements MonitoringCollector.StopEvent {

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
