package dev.lanshi.aiops.workers.machine;

import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import java.io.PrintStream;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import tools.jackson.databind.json.JsonMapper;

/**
 * CLI entrypoint for the local machine report/heartbeat agent.
 */
public final class MachineAgentCli {

    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );

    private MachineAgentCli() {}

    public static void main(String[] args) {
        System.exit(
            run(
                args,
                System.getenv(),
                System.out,
                System.err,
                new MachineAgent(System.out, System.getenv()),
                null
            )
        );
    }

    public static int run(
        String[] args,
        Map<String, String> environment,
        PrintStream output,
        PrintStream error,
        MachineAgent agent,
        MachineAgent.StopEvent stopEvent
    ) {
        MachineAgentConfigLoader.LoadedConfig loaded;
        try {
            loaded = MachineAgentConfigLoader.load(args, environment);
        } catch (AgentConfigException exception) {
            var detail = new LinkedHashMap<String, Object>();
            detail.put("code", "CONFIG_ERROR");
            detail.put("message", exception.getMessage());
            var body = new LinkedHashMap<String, Object>();
            body.put("event", "agent_error");
            body.put("ok", false);
            body.put("error", detail);
            output.println(CODEC.write(body));
            output.flush();
            return MachineAgent.EXIT_USAGE;
        }
        if (loaded.once()) {
            return agent.runOnce(loaded.config());
        }
        var stop = stopEvent;
        if (stop == null) {
            var latchStop = new LatchStopEvent();
            Runtime.getRuntime().addShutdownHook(
                new Thread(latchStop::stop)
            );
            stop = latchStop;
        }
        return agent.runDaemon(
            loaded.config(),
            stop,
            () -> System.nanoTime() / 1_000_000_000.0,
            agent::runReportCycle,
            agent::runHeartbeatCycle
        );
    }

    private static final class LatchStopEvent
        implements MachineAgent.StopEvent {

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
