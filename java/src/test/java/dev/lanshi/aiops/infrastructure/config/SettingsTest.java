package dev.lanshi.aiops.infrastructure.config;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class SettingsTest {

    @Test
    void defaultsMatchPythonBaseline() {
        var settings = Settings.fromEnv(Map.of());
        assertThat(settings.databaseUrl()).isEqualTo("sqlite:///./data/aiops.db");
        assertThat(settings.sessionTtlSeconds()).isEqualTo(28800);
        assertThat(settings.adminDisplayName()).isEqualTo("Administrator");
        assertThat(settings.allowedTargets()).containsExactly("localhost", "local");
        assertThat(settings.linuxAllowedHosts()).containsExactly("localhost", "local");
        assertThat(settings.dockerAllowedContainers()).isEmpty();
        assertThat(settings.actionStateRetentionDays()).isEqualTo(30);
        assertThat(settings.outboxDispatchIntervalSeconds()).isEqualTo(5.0);
        assertThat(settings.prodScriptsEnabled()).isTrue();
        assertThat(settings.notificationHubUrl()).isEqualTo("http://127.0.0.1:8788");
        assertThat(settings.feishuApiBaseUrl()).isEqualTo("https://open.feishu.cn");
        assertThat(settings.feishuDefaultTarget()).isEqualTo("lanshi-dev");
        assertThat(settings.dshPiBin()).isEqualTo("dsh-pi");
        assertThat(settings.dshPiBackend()).isEqualTo("cli");
        assertThat(settings.dshPiProfile()).isEqualTo("sdk");
        assertThat(settings.dshPiMaxTokens()).isNull();
        assertThat(settings.dshPiPermissionMode()).isEqualTo("workspace-write");
        assertThat(settings.apiBaseUrl()).isEqualTo("http://127.0.0.1:8080");
        assertThat(settings.jobLeaseSeconds()).isEqualTo(300);
        assertThat(settings.maxRequestBytes()).isEqualTo(1_048_576);
        assertThat(settings.extra()).isEmpty();
        assertThat(settings.apiToken()).isNull();
    }

    @Test
    void envOverridesApplyPythonParsingAndClamps() {
        var env = new HashMap<String, String>();
        env.put("AIOPS_DATABASE_URL", "postgres://user:pass@db:5432/aiops");
        env.put("DATABASE_URL", "sqlite:///ignored.db");
        env.put("AIOPS_API_TOKEN", " token ");
        env.put("AIOPS_WEBHOOK_TOKEN", "");
        env.put("AIOPS_SESSION_TTL_SECONDS", "10");
        env.put("AIOPS_ALLOWED_TARGETS", " a, b ,, ");
        env.put("AIOPS_OUTBOX_DISPATCH_ENABLED", " YES ");
        env.put("AIOPS_ACTION_STATE_RETENTION_DAYS", "0");
        env.put("AIOPS_OUTBOX_DISPATCH_INTERVAL_SECONDS", "0.1");
        env.put("AIOPS_MACHINE_OFFLINE_SECONDS", "not-a-number");
        env.put("AIOPS_FEISHU_API_BASE_URL", "");
        env.put("AIOPS_FEISHU_DEFAULT_TARGET", "");
        env.put("AIOPS_DSH_PI_BACKEND", " CLI ");
        env.put("AIOPS_DSH_PI_MAX_TOKENS", "512");
        env.put("AIOPS_DSH_PI_PERMISSION_TIMEOUT_SECONDS", " 0.2 ");
        env.put("AIOPS_TRIAGE_API_URL", "");
        env.put("AIOPS_API_URL", "http://api.local:9000");
        env.put("AIOPS_TRIAGE_STATE_DB", "");
        env.put("AIOPS_TRIAGE_MACHINE_ID", "");
        env.put("AIOPS_MACHINE_ID", " edge-1 ");
        env.put("AIOPS_OPENCLAW_AGENT_ID", "");
        env.put("AIOPS_MAX_REQUEST_BYTES", " 2048 ");
        var settings = Settings.fromEnv(env);

        assertThat(settings.databaseUrl())
            .isEqualTo("postgresql+psycopg://user:pass@db:5432/aiops");
        assertThat(settings.apiToken()).isEqualTo(" token ");
        assertThat(settings.effectiveWebhookToken()).isEqualTo(" token ");
        assertThat(settings.sessionTtlSeconds()).isEqualTo(60);
        assertThat(settings.allowedTargets()).containsExactly("a", "b");
        assertThat(settings.outboxDispatchEnabled()).isTrue();
        assertThat(settings.actionStateRetentionDays()).isEqualTo(1);
        assertThat(settings.outboxDispatchIntervalSeconds()).isEqualTo(0.5);
        assertThat(settings.machineOfflineSeconds()).isEqualTo(300);
        assertThat(settings.feishuApiBaseUrl()).isEqualTo("https://open.feishu.cn");
        assertThat(settings.feishuDefaultTarget()).isEqualTo("lanshi-dev");
        assertThat(settings.dshPiBackend()).isEqualTo("cli");
        assertThat(settings.dshPiMaxTokens()).isEqualTo(512);
        assertThat(settings.dshPiPermissionTimeoutSeconds()).isEqualTo(1.0);
        assertThat(settings.apiBaseUrl()).isEqualTo("http://api.local:9000");
        assertThat(settings.triageStateDbPath()).isEqualTo("data/triage_state.db");
        assertThat(settings.triageMachineId()).isEqualTo(" edge-1 ");
        assertThat(settings.openclawAgentId()).isEmpty();
        assertThat(settings.maxRequestBytes()).isEqualTo(2048);
    }

    @Test
    void maxTokensZeroBecomesNullAndDatabaseNormalizationIsIdempotent() {
        var settings = Settings.fromEnv(Map.of(
            "AIOPS_DSH_PI_MAX_TOKENS",
            "0",
            "AIOPS_DATABASE_URL",
            "postgresql://host/db"
        ));
        assertThat(settings.dshPiMaxTokens()).isNull();
        assertThat(settings.databaseUrl())
            .isEqualTo("postgresql+psycopg://host/db");
        assertThat(Settings.normalizeDatabaseUrl(settings.databaseUrl()))
            .isEqualTo(settings.databaseUrl());
        assertThat(Settings.normalizeDatabaseUrl("sqlite:///x.db"))
            .isEqualTo("sqlite:///x.db");
    }

    @Test
    void serverBindingMatchesPythonFallbacks() {
        assertThat(ServerBinding.resolveBindHost(Map.of())).isEqualTo("127.0.0.1");
        assertThat(ServerBinding.resolveBindHost(Map.of("AIOPS_HOST", "")))
            .isEqualTo("127.0.0.1");
        assertThat(ServerBinding.resolveBindHost(Map.of("AIOPS_HOST", "0.0.0.0")))
            .isEqualTo("0.0.0.0");
        assertThat(ServerBinding.resolveBindPort(Map.of())).isEqualTo(8080);
        assertThat(ServerBinding.resolveBindPort(Map.of("PORT", "")))
            .isEqualTo(8080);
        assertThat(ServerBinding.resolveBindPort(Map.of(
            "PORT",
            "",
            "AIOPS_PORT",
            "9090"
        ))).isEqualTo(9090);
        assertThat(ServerBinding.resolveBindPort(Map.of("PORT", " 8081 ")))
            .isEqualTo(8081);
        assertThat(ServerBinding.resolveBindPort(Map.of("PORT", "70000")))
            .isEqualTo(8080);
        assertThat(ServerBinding.resolveBindPort(Map.of("PORT", "abc")))
            .isEqualTo(8080);
    }
}
