"""Runtime configuration.

Only environment variable *names* are documented; values are supplied by the
deployment environment or a secret manager. The code never reads workspace
secret files such as linxi-chat-secrets.env or notification-callback-secret.txt.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]


def normalize_database_url(url: str) -> str:
    """Normalize Railway/Postgres URLs to the installed psycopg v3 driver."""

    if url.startswith("postgres://"):
        return "postgresql+psycopg://" + url[len("postgres://") :]
    if url.startswith("postgresql://"):
        return "postgresql+psycopg://" + url[len("postgresql://") :]
    return url


def resolve_bind_host() -> str:
    return os.environ.get("AIOPS_HOST") or "127.0.0.1"


def resolve_bind_port() -> int:
    raw = os.environ.get("PORT") or os.environ.get("AIOPS_PORT") or "8080"
    try:
        port = int(raw)
    except (TypeError, ValueError):
        return 8080
    return port if 1 <= port <= 65535 else 8080


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_tuple(name: str, default: tuple[str, ...]) -> tuple[str, ...]:
    raw = os.environ.get(name)
    if raw is None:
        return default
    values = tuple(item.strip() for item in raw.split(",") if item.strip())
    return values


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw)
    except ValueError:
        return default


@dataclass
class Settings:
    """Settings for all platform components.

    Values are plain strings for Secret references; no real credentials are
    stored in the repository.
    """

    database_url: str = "sqlite:///./data/aiops.db"
    api_token: str | None = None
    admin_username: str | None = None
    admin_password_hash: str | None = None
    admin_display_name: str = "Administrator"
    session_ttl_seconds: int = 28800
    webhook_token: str | None = None
    callback_secret: str | None = None
    callback_tolerance_seconds: int = 300
    dashboard_url: str = "http://127.0.0.1:8080/dashboard/"
    stackstorm_ui_url: str = ""
    stackstorm_recovery_webhook_url: str | None = None
    allowed_targets: tuple[str, ...] = ("localhost", "local")
    linux_allowed_hosts: tuple[str, ...] = ("localhost", "local")
    docker_allowed_containers: tuple[str, ...] = ()
    k8s_allowed_namespaces: tuple[str, ...] = ()
    action_state_db_path: str = "data/action_state.db"
    action_state_retention_days: int = 30
    outbox_dispatch_enabled: bool = False
    outbox_dispatch_interval_seconds: float = 5.0
    outbox_dispatch_batch_size: int = 100
    outbox_retention_days: int = 30
    prod_scripts_enabled: bool = True
    repository_root: str = str(REPO_ROOT)
    script_manifest: str | None = None
    host_catalog: str | None = None
    machine_registry: str | None = None
    machine_offline_seconds: int = 300
    notification_hub_url: str = "http://127.0.0.1:8788"
    notification_hub_token: str | None = None
    notification_channel: str | None = None
    notification_actions_enabled: bool = True
    feishu_event_verification_token: str | None = None
    feishu_event_encrypt_key: str | None = None
    feishu_app_id: str | None = None
    feishu_app_secret: str | None = None
    feishu_api_base_url: str = "https://open.feishu.cn"
    feishu_allowed_chat_ids: tuple[str, ...] = ()
    feishu_allowed_open_ids: tuple[str, ...] = ()
    feishu_bot_open_id: str | None = None
    feishu_default_target: str = "lanshi-dev"
    feishu_default_service: str = "feishu-ops"
    feishu_default_severity: str = "medium"
    feishu_approval_cards_enabled: bool = False
    feishu_approval_chat_id: str | None = None
    ai_provider: str = "openclaw"
    dsh_pi_bin: str = "dsh-pi"
    dsh_pi_home: str | None = None
    dsh_pi_timeout_seconds: float = 120.0
    dsh_pi_max_output_bytes: int = 65536
    dsh_pi_backend: str = "cli"
    dsh_pi_profile: str = "sdk"
    dsh_pi_sdk_home: str | None = None
    dsh_pi_sdk_bin: str | None = None
    dsh_pi_provider: str = "deepseek-official"
    dsh_pi_model: str = "deepseek-v4-flash"
    dsh_pi_fallback_models: tuple[str, ...] = ()
    dsh_pi_reasoning_effort: str | None = None
    dsh_pi_max_tokens: int | None = None
    dsh_pi_patches: tuple[str, ...] = ()
    dsh_pi_permission_mode: str = "workspace-write"
    dsh_pi_permission_timeout_seconds: float = 300.0
    dsh_pi_permission_poll_seconds: float = 1.0
    api_base_url: str = "http://127.0.0.1:8080"
    triage_poll_interval_seconds: float = 15.0
    triage_max_age_seconds: int = 3600
    triage_state_db_path: str = "data/triage_state.db"
    triage_state_retention_days: int = 7
    triage_quota_retry_max_attempts: int = 4
    triage_quota_retry_base_seconds: float = 300.0
    triage_quota_retry_max_seconds: float = 1800.0
    triage_notification_channel: str | None = None
    triage_execute_actions: bool = True
    triage_machine_id: str | None = None
    diagnostic_context_enabled: bool = False
    diagnostic_context_timeout_seconds: float = 8.0
    diagnostic_context_max_output_bytes: int = 4096
    diagnostic_context_max_items: int = 8
    job_lease_seconds: int = 300
    job_max_attempts: int = 3
    runbook_rules_path: str | None = None
    ssh_known_hosts: str | None = None
    watchdog_enabled: bool = False
    watchdog_interval_seconds: float = 60.0
    scheduler_enabled: bool = False
    scheduler_interval_seconds: float = 60.0
    watchdog_stale_ai_seconds: int = 900
    watchdog_stale_remediating_seconds: int = 900
    approval_expiry_reminder_seconds: int = 300
    openclaw_base_url: str = "http://127.0.0.1:3000"
    openclaw_api_key: str | None = None
    openclaw_agent_id: str = "ops-agent"
    openclaw_responses_path: str = "/v1/responses"
    openclaw_timeout_seconds: float = 15.0
    openclaw_max_response_bytes: int = 65536
    max_request_bytes: int = 1_048_576
    extra: dict[str, str] = field(default_factory=dict)

    @property
    def effective_webhook_token(self) -> str | None:
        return self.webhook_token or self.api_token

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            database_url=normalize_database_url(
                os.environ.get("AIOPS_DATABASE_URL")
                or os.environ.get("DATABASE_URL")
                or "sqlite:///./data/aiops.db"
            ),
            api_token=os.environ.get("AIOPS_API_TOKEN") or None,
            admin_username=os.environ.get("AIOPS_ADMIN_USERNAME") or None,
            admin_password_hash=os.environ.get("AIOPS_ADMIN_PASSWORD_HASH") or None,
            admin_display_name=os.environ.get("AIOPS_ADMIN_DISPLAY_NAME")
            or "Administrator",
            session_ttl_seconds=max(
                60, _env_int("AIOPS_SESSION_TTL_SECONDS", 28800)
            ),
            webhook_token=os.environ.get("AIOPS_WEBHOOK_TOKEN") or None,
            callback_secret=os.environ.get("AIOPS_CALLBACK_SECRET") or None,
            callback_tolerance_seconds=_env_int("AIOPS_CALLBACK_TOLERANCE_SECONDS", 300),
            dashboard_url=os.environ.get(
                "AIOPS_DASHBOARD_URL", "http://127.0.0.1:8080/dashboard/"
            ),
            stackstorm_ui_url=os.environ.get("AIOPS_STACKSTORM_UI_URL", ""),
            stackstorm_recovery_webhook_url=os.environ.get(
                "AIOPS_STACKSTORM_RECOVERY_WEBHOOK_URL"
            )
            or None,
            allowed_targets=_env_tuple(
                "AIOPS_ALLOWED_TARGETS", ("localhost", "local")
            ),
            linux_allowed_hosts=_env_tuple(
                "AIOPS_LINUX_ALLOWED_HOSTS", ("localhost", "local")
            ),
            docker_allowed_containers=_env_tuple(
                "AIOPS_DOCKER_ALLOWED_CONTAINERS", ()
            ),
            k8s_allowed_namespaces=_env_tuple(
                "AIOPS_K8S_ALLOWED_NAMESPACES", ()
            ),
            action_state_db_path=os.environ.get(
                "AIOPS_ACTION_STATE_DB", "data/action_state.db"
            ),
            action_state_retention_days=max(
                1, _env_int("AIOPS_ACTION_STATE_RETENTION_DAYS", 30)
            ),
            outbox_dispatch_enabled=_env_bool(
                "AIOPS_OUTBOX_DISPATCH_ENABLED", False
            ),
            outbox_dispatch_interval_seconds=max(
                0.5, _env_float("AIOPS_OUTBOX_DISPATCH_INTERVAL_SECONDS", 5.0)
            ),
            outbox_dispatch_batch_size=max(
                1, _env_int("AIOPS_OUTBOX_DISPATCH_BATCH_SIZE", 100)
            ),
            outbox_retention_days=max(
                1, _env_int("AIOPS_OUTBOX_RETENTION_DAYS", 30)
            ),
            prod_scripts_enabled=_env_bool("AIOPS_PROD_SCRIPTS_ENABLED", True),
            repository_root=os.environ.get("AIOPS_REPOSITORY_ROOT", str(REPO_ROOT)),
            script_manifest=os.environ.get("AIOPS_SCRIPT_MANIFEST") or None,
            host_catalog=os.environ.get("AIOPS_HOST_CATALOG") or None,
            machine_registry=os.environ.get("AIOPS_MACHINE_REGISTRY") or None,
            machine_offline_seconds=_env_int("AIOPS_MACHINE_OFFLINE_SECONDS", 300),
            notification_hub_url=os.environ.get(
                "AIOPS_NOTIFICATION_HUB_URL", "http://127.0.0.1:8788"
            ),
            notification_hub_token=os.environ.get("AIOPS_NOTIFICATION_HUB_TOKEN")
            or None,
            notification_channel=os.environ.get("AIOPS_NOTIFICATION_CHANNEL") or None,
            notification_actions_enabled=_env_bool(
                "AIOPS_NOTIFICATION_ACTIONS_ENABLED", True
            ),
            feishu_event_verification_token=(
                os.environ.get("AIOPS_FEISHU_EVENT_VERIFICATION_TOKEN") or None
            ),
            feishu_event_encrypt_key=(
                os.environ.get("AIOPS_FEISHU_EVENT_ENCRYPT_KEY") or None
            ),
            feishu_app_id=os.environ.get("AIOPS_FEISHU_APP_ID") or None,
            feishu_app_secret=os.environ.get("AIOPS_FEISHU_APP_SECRET") or None,
            feishu_api_base_url=(
                os.environ.get("AIOPS_FEISHU_API_BASE_URL", "https://open.feishu.cn")
                or "https://open.feishu.cn"
            ),
            feishu_allowed_chat_ids=_env_tuple("AIOPS_FEISHU_ALLOWED_CHAT_IDS", ()),
            feishu_allowed_open_ids=_env_tuple("AIOPS_FEISHU_ALLOWED_OPEN_IDS", ()),
            feishu_bot_open_id=os.environ.get("AIOPS_FEISHU_BOT_OPEN_ID") or None,
            feishu_default_target=(
                os.environ.get("AIOPS_FEISHU_DEFAULT_TARGET", "lanshi-dev")
                or "lanshi-dev"
            ),
            feishu_default_service=(
                os.environ.get("AIOPS_FEISHU_DEFAULT_SERVICE", "feishu-ops")
                or "feishu-ops"
            ),
            feishu_default_severity=(
                os.environ.get("AIOPS_FEISHU_DEFAULT_SEVERITY", "medium")
                or "medium"
            ),
            feishu_approval_cards_enabled=_env_bool(
                "AIOPS_FEISHU_APPROVAL_CARDS_ENABLED", False
            ),
            feishu_approval_chat_id=(
                os.environ.get("AIOPS_FEISHU_APPROVAL_CHAT_ID") or None
            ),
            ai_provider=os.environ.get("AIOPS_AI_PROVIDER", "openclaw") or "openclaw",
            dsh_pi_bin=os.environ.get("AIOPS_DSH_PI_BIN", "dsh-pi") or "dsh-pi",
            dsh_pi_home=os.environ.get("AIOPS_DSH_PI_HOME") or None,
            dsh_pi_timeout_seconds=_env_float(
                "AIOPS_DSH_PI_TIMEOUT_SECONDS", 120.0
            ),
            dsh_pi_max_output_bytes=_env_int(
                "AIOPS_DSH_PI_MAX_OUTPUT_BYTES", 65536
            ),
            dsh_pi_backend=(
                os.environ.get("AIOPS_DSH_PI_BACKEND", "cli").strip().lower()
                or "cli"
            ),
            dsh_pi_profile=os.environ.get("AIOPS_DSH_PI_PROFILE", "sdk")
            or "sdk",
            dsh_pi_sdk_home=(
                os.environ.get("AIOPS_DSH_PI_DSH_HOME")
                or os.environ.get("DSH_HOME")
                or None
            ),
            dsh_pi_sdk_bin=os.environ.get("AIOPS_DSH_PI_DSH_BIN") or None,
            dsh_pi_provider=os.environ.get(
                "AIOPS_DSH_PI_PROVIDER", "deepseek-official"
            )
            or "deepseek-official",
            dsh_pi_model=os.environ.get(
                "AIOPS_DSH_PI_MODEL", "deepseek-v4-flash"
            )
            or "deepseek-v4-flash",
            dsh_pi_fallback_models=_env_tuple(
                "AIOPS_DSH_PI_FALLBACK_MODELS", ()
            ),
            dsh_pi_reasoning_effort=(
                os.environ.get("AIOPS_DSH_PI_REASONING_EFFORT") or None
            ),
            dsh_pi_max_tokens=(
                _env_int("AIOPS_DSH_PI_MAX_TOKENS", 0) or None
            ),
            dsh_pi_patches=_env_tuple("AIOPS_DSH_PI_PATCHES", ()),
            dsh_pi_permission_mode=(
                os.environ.get("AIOPS_DSH_PI_PERMISSION_MODE", "workspace-write")
                or "workspace-write"
            ),
            dsh_pi_permission_timeout_seconds=max(
                1.0,
                _env_float("AIOPS_DSH_PI_PERMISSION_TIMEOUT_SECONDS", 300.0),
            ),
            dsh_pi_permission_poll_seconds=max(
                0.05,
                _env_float("AIOPS_DSH_PI_PERMISSION_POLL_SECONDS", 1.0),
            ),
            api_base_url=(
                os.environ.get("AIOPS_TRIAGE_API_URL")
                or os.environ.get("AIOPS_API_URL")
                or os.environ.get("AIOPS_INCIDENT_API_URL")
                or "http://127.0.0.1:8080"
            ),
            triage_poll_interval_seconds=max(
                0.5,
                _env_float("AIOPS_TRIAGE_POLL_INTERVAL_SECONDS", 15.0),
            ),
            triage_max_age_seconds=max(
                60, _env_int("AIOPS_TRIAGE_MAX_AGE_SECONDS", 3600)
            ),
            triage_state_db_path=os.environ.get(
                "AIOPS_TRIAGE_STATE_DB", "data/triage_state.db"
            )
            or "data/triage_state.db",
            triage_state_retention_days=max(
                1, _env_int("AIOPS_TRIAGE_STATE_RETENTION_DAYS", 7)
            ),
            triage_quota_retry_max_attempts=max(
                1, _env_int("AIOPS_TRIAGE_QUOTA_RETRY_MAX_ATTEMPTS", 4)
            ),
            triage_quota_retry_base_seconds=max(
                1.0, _env_float("AIOPS_TRIAGE_QUOTA_RETRY_BASE_SECONDS", 300.0)
            ),
            triage_quota_retry_max_seconds=max(
                1.0, _env_float("AIOPS_TRIAGE_QUOTA_RETRY_MAX_SECONDS", 1800.0)
            ),
            triage_notification_channel=(
                os.environ.get("AIOPS_TRIAGE_NOTIFICATION_CHANNEL") or None
            ),
            triage_execute_actions=_env_bool("AIOPS_TRIAGE_EXECUTE_ACTIONS", True),
            triage_machine_id=(
                os.environ.get("AIOPS_TRIAGE_MACHINE_ID")
                or os.environ.get("AIOPS_MACHINE_ID")
                or None
            ),
            diagnostic_context_enabled=_env_bool(
                "AIOPS_DIAGNOSTIC_CONTEXT_ENABLED", False
            ),
            diagnostic_context_timeout_seconds=max(
                0.5, _env_float("AIOPS_DIAGNOSTIC_CONTEXT_TIMEOUT_SECONDS", 8.0)
            ),
            diagnostic_context_max_output_bytes=max(
                256, _env_int("AIOPS_DIAGNOSTIC_CONTEXT_MAX_OUTPUT_BYTES", 4096)
            ),
            diagnostic_context_max_items=max(
                1, _env_int("AIOPS_DIAGNOSTIC_CONTEXT_MAX_ITEMS", 8)
            ),
            job_lease_seconds=max(10, _env_int("AIOPS_JOB_LEASE_SECONDS", 300)),
            job_max_attempts=max(1, _env_int("AIOPS_JOB_MAX_ATTEMPTS", 3)),
            runbook_rules_path=os.environ.get("AIOPS_RUNBOOK_RULES_PATH") or None,
            ssh_known_hosts=(
                os.environ.get("AIOPS_SSH_KNOWN_HOSTS")
                or os.environ.get("AIOPS_SSH_KNOWN_HOSTS_PATH")
                or None
            ),
            watchdog_enabled=_env_bool("AIOPS_WATCHDOG_ENABLED", False),
            watchdog_interval_seconds=max(
                1.0, _env_float("AIOPS_WATCHDOG_INTERVAL_SECONDS", 60.0)
            ),
            scheduler_enabled=_env_bool("AIOPS_SCHEDULER_ENABLED", False),
            scheduler_interval_seconds=max(
                1.0, _env_float("AIOPS_SCHEDULER_INTERVAL_SECONDS", 60.0)
            ),
            watchdog_stale_ai_seconds=max(
                30, _env_int("AIOPS_WATCHDOG_STALE_AI_SECONDS", 900)
            ),
            watchdog_stale_remediating_seconds=max(
                30, _env_int("AIOPS_WATCHDOG_STALE_REMEDIATING_SECONDS", 900)
            ),
            approval_expiry_reminder_seconds=max(
                0, _env_int("AIOPS_APPROVAL_EXPIRY_REMINDER_SECONDS", 300)
            ),
            openclaw_base_url=os.environ.get(
                "AIOPS_OPENCLAW_BASE_URL", "http://127.0.0.1:3000"
            ),
            openclaw_api_key=os.environ.get("AIOPS_OPENCLAW_API_KEY") or None,
            openclaw_agent_id=os.environ.get("AIOPS_OPENCLAW_AGENT_ID", "ops-agent"),
            openclaw_responses_path=os.environ.get(
                "AIOPS_OPENCLAW_RESPONSES_PATH", "/v1/responses"
            ),
            openclaw_timeout_seconds=_env_float("AIOPS_OPENCLAW_TIMEOUT_SECONDS", 15.0),
            openclaw_max_response_bytes=_env_int(
                "AIOPS_OPENCLAW_MAX_RESPONSE_BYTES", 65536
            ),
            max_request_bytes=_env_int("AIOPS_MAX_REQUEST_BYTES", 1_048_576),
        )
