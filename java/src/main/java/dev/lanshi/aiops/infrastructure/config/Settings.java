package dev.lanshi.aiops.infrastructure.config;

import java.nio.file.Path;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Immutable runtime configuration snapshot loaded from environment variables.
 *
 * <p>Variable names follow the Python implementation; values are supplied by
 * the deployment environment and never read from workspace secret files.
 */
public record Settings(
    String databaseUrl,
    String apiToken,
    String adminUsername,
    String adminPasswordHash,
    String adminDisplayName,
    int sessionTtlSeconds,
    String webhookToken,
    String callbackSecret,
    int callbackToleranceSeconds,
    String dashboardUrl,
    String stackstormUiUrl,
    String stackstormRecoveryWebhookUrl,
    List<String> allowedTargets,
    List<String> linuxAllowedHosts,
    List<String> dockerAllowedContainers,
    List<String> k8sAllowedNamespaces,
    String actionStateDbPath,
    int actionStateRetentionDays,
    boolean outboxDispatchEnabled,
    double outboxDispatchIntervalSeconds,
    int outboxDispatchBatchSize,
    int outboxRetentionDays,
    boolean prodScriptsEnabled,
    String repositoryRoot,
    String scriptManifest,
    String hostCatalog,
    String machineRegistry,
    int machineOfflineSeconds,
    String notificationHubUrl,
    String notificationHubToken,
    String notificationChannel,
    boolean notificationActionsEnabled,
    String feishuEventVerificationToken,
    String feishuEventEncryptKey,
    String feishuAppId,
    String feishuAppSecret,
    String feishuApiBaseUrl,
    List<String> feishuAllowedChatIds,
    List<String> feishuAllowedOpenIds,
    String feishuBotOpenId,
    String feishuDefaultTarget,
    String feishuDefaultService,
    String feishuDefaultSeverity,
    boolean feishuApprovalCardsEnabled,
    String feishuApprovalChatId,
    String aiProvider,
    String dshPiBin,
    String dshPiHome,
    double dshPiTimeoutSeconds,
    int dshPiMaxOutputBytes,
    String dshPiBackend,
    String dshPiProfile,
    String dshPiSdkHome,
    String dshPiSdkBin,
    String dshPiProvider,
    String dshPiModel,
    List<String> dshPiFallbackModels,
    String dshPiReasoningEffort,
    Integer dshPiMaxTokens,
    List<String> dshPiPatches,
    String dshPiPermissionMode,
    double dshPiPermissionTimeoutSeconds,
    double dshPiPermissionPollSeconds,
    String apiBaseUrl,
    double triagePollIntervalSeconds,
    int triageMaxAgeSeconds,
    String triageStateDbPath,
    int triageStateRetentionDays,
    int triageQuotaRetryMaxAttempts,
    double triageQuotaRetryBaseSeconds,
    double triageQuotaRetryMaxSeconds,
    String triageNotificationChannel,
    boolean triageExecuteActions,
    String triageMachineId,
    boolean diagnosticContextEnabled,
    double diagnosticContextTimeoutSeconds,
    int diagnosticContextMaxOutputBytes,
    int diagnosticContextMaxItems,
    int jobLeaseSeconds,
    int jobMaxAttempts,
    String runbookRulesPath,
    String sshKnownHosts,
    boolean watchdogEnabled,
    double watchdogIntervalSeconds,
    boolean schedulerEnabled,
    double schedulerIntervalSeconds,
    int watchdogStaleAiSeconds,
    int watchdogStaleRemediatingSeconds,
    int approvalExpiryReminderSeconds,
    String openclawBaseUrl,
    String openclawApiKey,
    String openclawAgentId,
    String openclawResponsesPath,
    double openclawTimeoutSeconds,
    int openclawMaxResponseBytes,
    int maxRequestBytes,
    Map<String, String> extra
) {

    public Settings {
        allowedTargets = immutableList(allowedTargets);
        linuxAllowedHosts = immutableList(linuxAllowedHosts);
        dockerAllowedContainers = immutableList(dockerAllowedContainers);
        k8sAllowedNamespaces = immutableList(k8sAllowedNamespaces);
        feishuAllowedChatIds = immutableList(feishuAllowedChatIds);
        feishuAllowedOpenIds = immutableList(feishuAllowedOpenIds);
        dshPiFallbackModels = immutableList(dshPiFallbackModels);
        dshPiPatches = immutableList(dshPiPatches);
        extra = extra == null ? Map.of() : Map.copyOf(extra);
    }

    public static Settings fromEnvironment() {
        return fromEnv(System.getenv());
    }

    public static Settings fromEnv(Map<String, String> env) {
        String defaultRepositoryRoot = Path.of("").toAbsolutePath().toString();
        return new Settings(
            normalizeDatabaseUrl(
                firstNonEmpty(
                    env.get("AIOPS_DATABASE_URL"),
                    env.get("DATABASE_URL"),
                    "sqlite:///./data/aiops.db"
                )
            ),
            emptyToNull(env.get("AIOPS_API_TOKEN")),
            emptyToNull(env.get("AIOPS_ADMIN_USERNAME")),
            emptyToNull(env.get("AIOPS_ADMIN_PASSWORD_HASH")),
            firstNonEmpty(
                env.get("AIOPS_ADMIN_DISPLAY_NAME"),
                "Administrator"
            ),
            Math.max(60, envInt(env, "AIOPS_SESSION_TTL_SECONDS", 28800)),
            emptyToNull(env.get("AIOPS_WEBHOOK_TOKEN")),
            emptyToNull(env.get("AIOPS_CALLBACK_SECRET")),
            envInt(env, "AIOPS_CALLBACK_TOLERANCE_SECONDS", 300),
            firstNonNull(
                env.get("AIOPS_DASHBOARD_URL"),
                "http://127.0.0.1:8080/dashboard/"
            ),
            firstNonNull(env.get("AIOPS_STACKSTORM_UI_URL"), ""),
            emptyToNull(env.get("AIOPS_STACKSTORM_RECOVERY_WEBHOOK_URL")),
            envTuple(env, "AIOPS_ALLOWED_TARGETS", List.of("localhost", "local")),
            envTuple(env, "AIOPS_LINUX_ALLOWED_HOSTS", List.of("localhost", "local")),
            envTuple(env, "AIOPS_DOCKER_ALLOWED_CONTAINERS", List.of()),
            envTuple(env, "AIOPS_K8S_ALLOWED_NAMESPACES", List.of()),
            firstNonNull(
                env.get("AIOPS_ACTION_STATE_DB"),
                "data/action_state.db"
            ),
            Math.max(
                1,
                envInt(env, "AIOPS_ACTION_STATE_RETENTION_DAYS", 30)
            ),
            envBool(env, "AIOPS_OUTBOX_DISPATCH_ENABLED", false),
            Math.max(
                0.5,
                envFloat(env, "AIOPS_OUTBOX_DISPATCH_INTERVAL_SECONDS", 5.0)
            ),
            Math.max(
                1,
                envInt(env, "AIOPS_OUTBOX_DISPATCH_BATCH_SIZE", 100)
            ),
            Math.max(1, envInt(env, "AIOPS_OUTBOX_RETENTION_DAYS", 30)),
            envBool(env, "AIOPS_PROD_SCRIPTS_ENABLED", true),
            firstNonNull(env.get("AIOPS_REPOSITORY_ROOT"), defaultRepositoryRoot),
            emptyToNull(env.get("AIOPS_SCRIPT_MANIFEST")),
            emptyToNull(env.get("AIOPS_HOST_CATALOG")),
            emptyToNull(env.get("AIOPS_MACHINE_REGISTRY")),
            envInt(env, "AIOPS_MACHINE_OFFLINE_SECONDS", 300),
            firstNonNull(
                env.get("AIOPS_NOTIFICATION_HUB_URL"),
                "http://127.0.0.1:8788"
            ),
            emptyToNull(env.get("AIOPS_NOTIFICATION_HUB_TOKEN")),
            emptyToNull(env.get("AIOPS_NOTIFICATION_CHANNEL")),
            envBool(env, "AIOPS_NOTIFICATION_ACTIONS_ENABLED", true),
            emptyToNull(env.get("AIOPS_FEISHU_EVENT_VERIFICATION_TOKEN")),
            emptyToNull(env.get("AIOPS_FEISHU_EVENT_ENCRYPT_KEY")),
            emptyToNull(env.get("AIOPS_FEISHU_APP_ID")),
            emptyToNull(env.get("AIOPS_FEISHU_APP_SECRET")),
            firstNonEmpty(
                env.get("AIOPS_FEISHU_API_BASE_URL"),
                "https://open.feishu.cn"
            ),
            envTuple(env, "AIOPS_FEISHU_ALLOWED_CHAT_IDS", List.of()),
            envTuple(env, "AIOPS_FEISHU_ALLOWED_OPEN_IDS", List.of()),
            emptyToNull(env.get("AIOPS_FEISHU_BOT_OPEN_ID")),
            firstNonEmpty(
                env.get("AIOPS_FEISHU_DEFAULT_TARGET"),
                "lanshi-dev"
            ),
            firstNonEmpty(
                env.get("AIOPS_FEISHU_DEFAULT_SERVICE"),
                "feishu-ops"
            ),
            firstNonEmpty(
                env.get("AIOPS_FEISHU_DEFAULT_SEVERITY"),
                "medium"
            ),
            envBool(env, "AIOPS_FEISHU_APPROVAL_CARDS_ENABLED", false),
            emptyToNull(env.get("AIOPS_FEISHU_APPROVAL_CHAT_ID")),
            firstNonEmpty(env.get("AIOPS_AI_PROVIDER"), "openclaw"),
            firstNonEmpty(env.get("AIOPS_DSH_PI_BIN"), "dsh-pi"),
            emptyToNull(env.get("AIOPS_DSH_PI_HOME")),
            envFloat(env, "AIOPS_DSH_PI_TIMEOUT_SECONDS", 120.0),
            envInt(env, "AIOPS_DSH_PI_MAX_OUTPUT_BYTES", 65536),
            normalizeCliBackend(env.get("AIOPS_DSH_PI_BACKEND")),
            firstNonEmpty(env.get("AIOPS_DSH_PI_PROFILE"), "sdk"),
            firstNonEmpty(
                env.get("AIOPS_DSH_PI_DSH_HOME"),
                env.get("DSH_HOME"),
                null
            ),
            emptyToNull(env.get("AIOPS_DSH_PI_DSH_BIN")),
            firstNonEmpty(
                env.get("AIOPS_DSH_PI_PROVIDER"),
                "deepseek-official"
            ),
            firstNonEmpty(
                env.get("AIOPS_DSH_PI_MODEL"),
                "deepseek-v4-flash"
            ),
            envTuple(env, "AIOPS_DSH_PI_FALLBACK_MODELS", List.of()),
            emptyToNull(env.get("AIOPS_DSH_PI_REASONING_EFFORT")),
            nullablePositiveInt(env, "AIOPS_DSH_PI_MAX_TOKENS"),
            envTuple(env, "AIOPS_DSH_PI_PATCHES", List.of()),
            firstNonEmpty(
                env.get("AIOPS_DSH_PI_PERMISSION_MODE"),
                "workspace-write"
            ),
            Math.max(
                1.0,
                envFloat(env, "AIOPS_DSH_PI_PERMISSION_TIMEOUT_SECONDS", 300.0)
            ),
            Math.max(
                0.05,
                envFloat(env, "AIOPS_DSH_PI_PERMISSION_POLL_SECONDS", 1.0)
            ),
            firstNonEmpty(
                env.get("AIOPS_TRIAGE_API_URL"),
                env.get("AIOPS_API_URL"),
                env.get("AIOPS_INCIDENT_API_URL"),
                "http://127.0.0.1:8080"
            ),
            Math.max(
                0.5,
                envFloat(env, "AIOPS_TRIAGE_POLL_INTERVAL_SECONDS", 15.0)
            ),
            Math.max(60, envInt(env, "AIOPS_TRIAGE_MAX_AGE_SECONDS", 3600)),
            firstNonEmpty(
                env.get("AIOPS_TRIAGE_STATE_DB"),
                "data/triage_state.db"
            ),
            Math.max(
                1,
                envInt(env, "AIOPS_TRIAGE_STATE_RETENTION_DAYS", 7)
            ),
            Math.max(
                1,
                envInt(env, "AIOPS_TRIAGE_QUOTA_RETRY_MAX_ATTEMPTS", 4)
            ),
            Math.max(
                1.0,
                envFloat(env, "AIOPS_TRIAGE_QUOTA_RETRY_BASE_SECONDS", 300.0)
            ),
            Math.max(
                1.0,
                envFloat(env, "AIOPS_TRIAGE_QUOTA_RETRY_MAX_SECONDS", 1800.0)
            ),
            emptyToNull(env.get("AIOPS_TRIAGE_NOTIFICATION_CHANNEL")),
            envBool(env, "AIOPS_TRIAGE_EXECUTE_ACTIONS", true),
            firstNonEmpty(
                env.get("AIOPS_TRIAGE_MACHINE_ID"),
                env.get("AIOPS_MACHINE_ID"),
                null
            ),
            envBool(env, "AIOPS_DIAGNOSTIC_CONTEXT_ENABLED", false),
            Math.max(
                0.5,
                envFloat(env, "AIOPS_DIAGNOSTIC_CONTEXT_TIMEOUT_SECONDS", 8.0)
            ),
            Math.max(
                256,
                envInt(env, "AIOPS_DIAGNOSTIC_CONTEXT_MAX_OUTPUT_BYTES", 4096)
            ),
            Math.max(1, envInt(env, "AIOPS_DIAGNOSTIC_CONTEXT_MAX_ITEMS", 8)),
            Math.max(10, envInt(env, "AIOPS_JOB_LEASE_SECONDS", 300)),
            Math.max(1, envInt(env, "AIOPS_JOB_MAX_ATTEMPTS", 3)),
            emptyToNull(env.get("AIOPS_RUNBOOK_RULES_PATH")),
            firstNonEmpty(
                env.get("AIOPS_SSH_KNOWN_HOSTS"),
                env.get("AIOPS_SSH_KNOWN_HOSTS_PATH"),
                null
            ),
            envBool(env, "AIOPS_WATCHDOG_ENABLED", false),
            Math.max(1.0, envFloat(env, "AIOPS_WATCHDOG_INTERVAL_SECONDS", 60.0)),
            envBool(env, "AIOPS_SCHEDULER_ENABLED", false),
            Math.max(1.0, envFloat(env, "AIOPS_SCHEDULER_INTERVAL_SECONDS", 60.0)),
            Math.max(30, envInt(env, "AIOPS_WATCHDOG_STALE_AI_SECONDS", 900)),
            Math.max(
                30,
                envInt(env, "AIOPS_WATCHDOG_STALE_REMEDIATING_SECONDS", 900)
            ),
            Math.max(
                0,
                envInt(env, "AIOPS_APPROVAL_EXPIRY_REMINDER_SECONDS", 300)
            ),
            firstNonNull(
                env.get("AIOPS_OPENCLAW_BASE_URL"),
                "http://127.0.0.1:3000"
            ),
            emptyToNull(env.get("AIOPS_OPENCLAW_API_KEY")),
            firstNonNull(env.get("AIOPS_OPENCLAW_AGENT_ID"), "ops-agent"),
            firstNonNull(
                env.get("AIOPS_OPENCLAW_RESPONSES_PATH"),
                "/v1/responses"
            ),
            envFloat(env, "AIOPS_OPENCLAW_TIMEOUT_SECONDS", 15.0),
            envInt(env, "AIOPS_OPENCLAW_MAX_RESPONSE_BYTES", 65536),
            envInt(env, "AIOPS_MAX_REQUEST_BYTES", 1_048_576),
            Map.of()
        );
    }

    public static String normalizeDatabaseUrl(String url) {
        if (url.startsWith("postgres://")) {
            return "postgresql+psycopg://" + url.substring("postgres://".length());
        }
        if (url.startsWith("postgresql://")) {
            return "postgresql+psycopg://"
                + url.substring("postgresql://".length());
        }
        return url;
    }

    public String effectiveWebhookToken() {
        if (webhookToken != null && !webhookToken.isEmpty()) {
            return webhookToken;
        }
        return apiToken;
    }

    private static List<String> immutableList(List<String> values) {
        return values == null ? List.of() : List.copyOf(values);
    }

    private static String emptyToNull(String value) {
        return value == null || value.isEmpty() ? null : value;
    }

    private static String firstNonNull(String first, String fallback) {
        return first != null ? first : fallback;
    }

    private static String firstNonEmpty(String... values) {
        for (String value : values) {
            if (value != null && !value.isEmpty()) {
                return value;
            }
        }
        return null;
    }

    private static String normalizeCliBackend(String value) {
        var raw = firstNonNull(value, "cli").strip().toLowerCase();
        return raw.isEmpty() ? "cli" : raw;
    }

    private static boolean envBool(
        Map<String, String> env,
        String name,
        boolean defaultValue
    ) {
        var raw = env.get(name);
        if (raw == null) {
            return defaultValue;
        }
        return switch (raw.strip().toLowerCase()) {
            case "1", "true", "yes", "on" -> true;
            default -> false;
        };
    }

    private static List<String> envTuple(
        Map<String, String> env,
        String name,
        List<String> defaultValue
    ) {
        var raw = env.get(name);
        if (raw == null) {
            return defaultValue;
        }
        return Arrays.stream(raw.split(","))
            .map(String::strip)
            .filter(value -> !value.isEmpty())
            .toList();
    }

    private static double envFloat(
        Map<String, String> env,
        String name,
        double defaultValue
    ) {
        var raw = env.get(name);
        if (raw == null || raw.isBlank()) {
            return defaultValue;
        }
        try {
            return Double.parseDouble(raw.trim());
        } catch (NumberFormatException exception) {
            return defaultValue;
        }
    }

    private static int envInt(
        Map<String, String> env,
        String name,
        int defaultValue
    ) {
        var raw = env.get(name);
        if (raw == null || raw.isBlank()) {
            return defaultValue;
        }
        try {
            return Integer.parseInt(raw.trim());
        } catch (NumberFormatException exception) {
            return defaultValue;
        }
    }

    private static Integer nullablePositiveInt(
        Map<String, String> env,
        String name
    ) {
        int parsed = envInt(env, name, 0);
        return parsed == 0 ? null : parsed;
    }
}
