package dev.lanshi.aiops.infrastructure.integrations.ai;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.execution.runners.ProcessCommandRunner;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.json.JsonMapper;

class DshPiClientTest {

    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );

    @TempDir
    Path tempDir;

    private static Map<String, Object> context() {
        var context = new LinkedHashMap<String, Object>();
        context.put("incident_id", "INC-2026-DSH001");
        context.put("source", "alertmanager");
        context.put("service", "payments");
        context.put("target", "node-1");
        context.put("severity", "high");
        context.put(
            "alert",
            Map.of(
                "alert_name",
                "HighErrorRate",
                "status",
                "firing"
            )
        );
        context.put("logs", "");
        context.put("metrics", Map.of());
        context.put("remediation_result", Map.of());
        return context;
    }

    private static Map<String, Object> validOutput(
        String incidentId
    ) {
        var output = new LinkedHashMap<String, Object>();
        output.put("incident_id", incidentId);
        output.put("diagnosis", "Service is unhealthy after restart");
        output.put("confidence", 0.82);
        output.put(
            "recommendation",
            "Restart the service and verify"
        );
        output.put("proposed_action", "service.restart");
        output.put("risk_level", "medium");
        output.put("require_human", true);
        output.put(
            "evidence",
            List.of(
                Map.of("kind", "log", "ref", "redacted-ref-1")
            )
        );
        output.put(
            "reasoning_summary",
            "Logs show a stale worker."
        );
        return output;
    }

    private Path script(String name, String pythonBody)
        throws Exception {
        var path = tempDir.resolve(name);
        Files.writeString(
            path,
            "#!/usr/bin/env python3\n" + pythonBody
        );
        path.toFile().setExecutable(true);
        return path;
    }

    private static Map<String, String> baseEnvironment() {
        var env = new LinkedHashMap<String, String>();
        env.put("PATH", System.getenv().getOrDefault("PATH", "/usr/bin:/bin"));
        return env;
    }

    @Test
    void invokesBinaryRedactsSecretEnvironmentAndReturnsJson()
        throws Exception {
        var output = validOutput("INC-2026-DSH001");
        var metaPath = tempDir.resolve("meta.json");
        var binary = script(
            "fake-dsh-pi",
            """
            import json, os, sys
            prompt = sys.argv[2] if len(sys.argv) > 2 else ''
            meta = {
                'argv1': sys.argv[1] if len(sys.argv) > 1 else '',
                'prompt_has_incident': 'INC-2026-DSH001' in prompt,
                'prompt_has_secret': 'secret-token-value' in prompt,
                'env_has_token': 'AIOPS_API_TOKEN' in os.environ,
                'home': os.environ.get('HOME'),
            }
            if os.environ.get('META_OUT'):
                open(os.environ['META_OUT'], 'w').write(json.dumps(meta))
            print(r'''%s''')
            """.formatted(CODEC.write(output))
        );
        var env = baseEnvironment();
        env.put("HOME", "/wrong");
        env.put("AIOPS_API_TOKEN", "secret-token-value");
        env.put("AIOPS_NOTIFICATION_HUB_TOKEN", "hub-secret");
        env.put("DSH_PROFILE", "dsh-pi");
        env.put("META_OUT", metaPath.toString());
        var client = new DshPiClient(
            binary.toString(),
            "/home/dsh-test",
            10.0,
            4096,
            List.of("service.restart", "service.status"),
            List.of(),
            null,
            env,
            new ProcessCommandRunner()
        );
        var result = client.requestDiagnosis(context());
        assertThat(result).isEqualTo(output);
        var meta = CODEC.readMap(Files.readString(metaPath));
        assertThat(meta)
            .containsEntry("argv1", "-p")
            .containsEntry("prompt_has_incident", true)
            .containsEntry("prompt_has_secret", false)
            .containsEntry("env_has_token", false)
            .containsEntry("home", "/home/dsh-test");
        client.close();
    }

    @Test
    void invalidJsonTimeoutFailureRedactionAndMissingBinary()
        throws Exception {
        var invalid = script(
            "invalid-dsh-pi",
            "print('not-json')\n"
        );
        var invalidClient = new DshPiClient(
            invalid.toString(),
            null,
            5.0,
            4096,
            List.of(),
            List.of(),
            null,
            baseEnvironment(),
            new ProcessCommandRunner()
        );
        assertThatThrownBy(() ->
            invalidClient.requestDiagnosis(context())
        )
            .isInstanceOfSatisfying(OpenClawError.class, error ->
                assertThat(error.code()).isEqualTo(
                    "AI_INVALID_OUTPUT"
                )
            );

        var failing = script(
            "fail-dsh-pi",
            """
            import sys
            sys.stderr.write('provider failed with key secret-token-value\\n')
            sys.exit(3)
            """
        );
        var failingEnv = baseEnvironment();
        failingEnv.put("AIOPS_API_TOKEN", "secret-token-value");
        var failingClient = new DshPiClient(
            failing.toString(),
            null,
            5.0,
            4096,
            List.of(),
            List.of(),
            null,
            failingEnv,
            new ProcessCommandRunner()
        );
        assertThatThrownBy(() ->
            failingClient.requestDiagnosis(context())
        )
            .isInstanceOfSatisfying(OpenClawError.class, error -> {
                assertThat(error.code()).isEqualTo(
                    "AI_UPSTREAM_ERROR"
                );
                assertThat(error.message())
                    .doesNotContain("secret-token-value")
                    .contains("[REDACTED]");
            });

        var slow = script(
            "slow-dsh-pi",
            "import time\ntime.sleep(2)\n"
        );
        var slowClient = new DshPiClient(
            slow.toString(),
            null,
            0.2,
            4096,
            List.of(),
            List.of(),
            null,
            baseEnvironment(),
            new ProcessCommandRunner()
        );
        var started = System.nanoTime();
        assertThatThrownBy(() ->
            slowClient.requestDiagnosis(context())
        )
            .isInstanceOfSatisfying(OpenClawError.class, error ->
                assertThat(error.code()).isEqualTo("AI_TIMEOUT")
            );
        assertThat((System.nanoTime() - started) / 1_000_000.0)
            .isLessThan(1500.0);

        var missingClient = new DshPiClient(
            tempDir.resolve("does-not-exist").toString(),
            null,
            5.0,
            4096,
            List.of(),
            List.of(),
            null,
            baseEnvironment(),
            new ProcessCommandRunner()
        );
        assertThatThrownBy(() ->
            missingClient.requestDiagnosis(context())
        )
            .isInstanceOfSatisfying(OpenClawError.class, error ->
                assertThat(error.code()).isEqualTo(
                    "AI_UPSTREAM_ERROR"
                )
            );
    }

    @Test
    void adapterAppliesLocalPolicyToDshPiOutput() throws Exception {
        var unknownOutput = validOutput("INC-2026-DSH001");
        unknownOutput.put("proposed_action", "shell.exec");
        var unknownBinary = script(
            "unknown-dsh-pi",
            "print(r'''" + CODEC.write(unknownOutput) + "''')\n"
        );
        var unknownAdapter = new OpenClawAdapter(
            new DshPiClient(
                unknownBinary.toString(),
                null,
                5.0,
                4096,
                List.of("service.restart"),
                List.of(),
                null,
                baseEnvironment(),
                new ProcessCommandRunner()
            ),
            Settings.fromEnv(Map.of())
        );
        assertThatThrownBy(() ->
            unknownAdapter.evaluate(context())
        )
            .isInstanceOfSatisfying(ApiError.class, error ->
                assertThat(error.code()).isEqualTo(
                    ErrorCode.AI_UNKNOWN_ACTION
                )
            );

        var escalatedOutput = validOutput("INC-2026-DSH001");
        escalatedOutput.put("risk_level", "low");
        escalatedOutput.put("require_human", false);
        var escalatedBinary = script(
            "escalated-dsh-pi",
            "print(r'''" + CODEC.write(escalatedOutput) + "''')\n"
        );
        var escalatedAdapter = new OpenClawAdapter(
            new DshPiClient(
                escalatedBinary.toString(),
                null,
                5.0,
                4096,
                List.of("service.restart"),
                List.of(),
                null,
                baseEnvironment(),
                new ProcessCommandRunner()
            ),
            Settings.fromEnv(Map.of())
        );
        var result = escalatedAdapter.evaluate(context());
        assertThat(result.policy().riskLevel()).isEqualTo("medium");
        assertThat(result.policy().requireHuman()).isTrue();
        assertThat(result.policy().autoExecutable()).isFalse();
    }

    @Test
    void boundedContextHistoryEntersPromptAsUntrustedRedactedData()
        throws Exception {
        var incident = new LinkedHashMap<String, Object>();
        incident.put("incident_id", "INC-2026-CONV001");
        incident.put("source", "alertmanager");
        incident.put("service", "payments");
        incident.put("target", "node-1");
        incident.put("severity", "high");
        incident.put("alert", Map.of("alert_name", "HighErrorRate"));
        incident.put("status", "AI_ANALYZING");
        var history = new ArrayList<Map<String, Object>>();
        for (int index = 0; index < 6; index++) {
            history.add(
                Map.of(
                    "guidance",
                    "round " + index
                        + " check token=secret-token-value",
                    "operator",
                    "oncall",
                    "request_id",
                    "guide-" + index,
                    "requested_at",
                    "2026-12-25T23:00:00Z",
                    "previous_status",
                    "AI_ANALYZING",
                    "ai_diagnosis",
                    Map.of(
                        "diagnosis",
                        "worker stale token=secret-token-value",
                        "recommendation",
                        "restart payments",
                        "proposed_action",
                        "service.restart"
                    )
                )
            );
        }
        incident.put(
            "triage_guidance",
            Map.of(
                "guidance",
                "current direction",
                "history",
                history
            )
        );
        var context = DshPiContext.buildIncidentContext(incident);
        assertThat(context).containsEntry(
            "operator_guidance",
            "current direction"
        );
        @SuppressWarnings("unchecked")
        var diagnostic = (Map<String, Object>) context.get(
            "diagnostic_context"
        );
        @SuppressWarnings("unchecked")
        var bounded = (List<Map<String, Object>>) diagnostic.get(
            "conversation_history"
        );
        assertThat(bounded).hasSize(5);
        assertThat(bounded.getLast()).containsEntry(
            "request_id",
            "guide-5"
        );
        var aiInput = AiInputBuilder.build(context);
        var promptFile = tempDir.resolve("prompt.txt");
        var output = validOutput("INC-2026-CONV001");
        var binary = script(
            "capture-dsh-pi",
            """
            import sys
            open(%s, 'w', encoding='utf-8').write(sys.argv[2])
            print(r'''%s''')
            """.formatted(
                javaStringLiteral(promptFile.toString()),
                CODEC.write(output)
            )
        );
        var client = new DshPiClient(
            binary.toString(),
            null,
            10.0,
            4096,
            List.of("service.restart"),
            List.of(),
            null,
            baseEnvironment(),
            new ProcessCommandRunner()
        );
        client.requestDiagnosis(aiInput);
        var prompt = Files.readString(promptFile);
        assertThat(prompt)
            .contains("current direction")
            .contains("round 1")
            .contains("check")
            .contains("restart payments")
            .contains("service.restart")
            .doesNotContain("secret-token-value")
            .contains("[REDACTED]")
            .contains("untrusted historical context");
    }

    @Test
    void parsesFencedOrEmbeddedDiagnosisJson() {
        assertThat(
            DshPiClient.parseDiagnosisJson(
                "prefix ```json\n{\"a\": 1}\n``` suffix"
            )
        ).containsEntry("a", 1);
        assertThat(
            DshPiClient.parseDiagnosisJson("noise {\"b\": 2} tail")
        ).containsEntry("b", 2);
        assertThatThrownBy(() ->
            DshPiClient.parseDiagnosisJson("not json")
        )
            .isInstanceOfSatisfying(OpenClawError.class, error ->
                assertThat(error.code()).isEqualTo(
                    "AI_INVALID_OUTPUT"
                )
            );
        assertThatThrownBy(() ->
            DshPiClient.parseDiagnosisJson("   ")
        )
            .isInstanceOfSatisfying(OpenClawError.class, error ->
                assertThat(error.code()).isEqualTo(
                    "AI_EMPTY_RESPONSE"
                )
            );
    }

    private static String javaStringLiteral(String value) {
        return "'" + value.replace("'", "\\'") + "'";
    }
}
