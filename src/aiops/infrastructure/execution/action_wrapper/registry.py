"""Action registry and built-in handlers for controlled operations."""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Protocol

from aiops.infrastructure.config import Settings
from aiops.infrastructure.execution.runners import DockerRunner, KubernetesRunner, LinuxRunner, RunnerError
from aiops.infrastructure.execution.runners.base import clean_output
from aiops.infrastructure.execution.action_wrapper.script_manifest import ManifestScript, ScriptManifestError, file_sha256, load_script_manifest


class ActionError(Exception):
    def __init__(
        self,
        code: str,
        message: str,
        *,
        exit_code: int = 6,
        details: Any = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.exit_code = exit_code
        self.details = details


@dataclass
class ActionContext:
    incident_id: str
    action: str
    target: str
    params: dict[str, Any]
    timeout_seconds: float
    definition: "ActionDefinition | None" = None


@dataclass
class ActionDefinition:
    name: str
    description: str
    schema: dict[str, Any]
    handler: Callable[[ActionContext], dict[str, Any] | None]
    timeout_seconds: float = 30.0
    retry_policy: dict[str, Any] = field(
        default_factory=lambda: {
            "max_attempts": 1,
            "backoff_seconds": 0,
            "decided_by": "stackstorm",
        }
    )
    idempotency_key: str = "action:sha256(incident_id,action,target,params)"
    risk_level: str = "medium"
    requires_human: bool = True
    auto_execute: bool = False
    read_only: bool = False
    deduplicate: bool = True
    targets: frozenset[str] | None = None
    free_text_fields: frozenset[str] = field(default_factory=frozenset)
    health_check: Callable[[ActionContext], dict[str, Any] | bool] | None = None
    category: str = "general"
    source_script: str | None = None
    rollback_action: str | None = None
    pre_check_action: str | None = None
    post_check_action: str | None = None
    legacy_rollback_exempt: bool = False

    def metadata(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "timeout_seconds": self.timeout_seconds,
            "retry_policy": dict(self.retry_policy),
            "idempotency_key": self.idempotency_key if self.deduplicate else None,
            "health_check": self.health_check is not None,
            "risk_level": self.risk_level,
            "requires_human": self.requires_human,
            "auto_execute": self.auto_execute,
            "read_only": self.read_only,
            "deduplicate": self.deduplicate,
            "targets": sorted(self.targets) if self.targets is not None else None,
            "category": self.category,
            "source_script": self.source_script,
            "rollback_action": self.rollback_action,
            "pre_check_action": self.pre_check_action,
            "post_check_action": self.post_check_action,
            "schema": self.schema,
        }


class ActionRegistry:
    def __init__(self) -> None:
        self._actions: dict[str, ActionDefinition] = {}

    def register(self, definition: ActionDefinition) -> ActionDefinition:
        if definition.name in self._actions:
            raise ValueError(f"Action already registered: {definition.name}")
        self._actions[definition.name] = definition
        return definition

    def get(self, name: str) -> ActionDefinition | None:
        return self._actions.get(name)

    def require(self, name: str) -> ActionDefinition:
        definition = self.get(name)
        if definition is None:
            raise KeyError(name)
        return definition

    def names(self) -> list[str]:
        return sorted(self._actions)

    def all(self) -> list[ActionDefinition]:
        return [self._actions[name] for name in self.names()]

    def describe(self) -> list[dict[str, Any]]:
        return [definition.metadata() for definition in self.all()]


def _param_string(*, max_length: int = 128, pattern: str | None = None) -> dict[str, Any]:
    schema: dict[str, Any] = {"type": "string", "minLength": 1, "maxLength": max_length}
    if pattern:
        schema["pattern"] = pattern
    return schema


def _closed_object(properties: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": properties,
        "required": required or [],
        "additionalProperties": False,
    }


class ScriptExecutor(Protocol):
    def run(
        self,
        script_path: Path,
        args: list[str],
        *,
        timeout: float,
        expected_sha256: str | None,
    ) -> dict[str, Any]: ...


class LocalScriptExecutor:
    """Run a manifest script locally with fixed argv and optional digest check."""

    def run(
        self,
        script_path: Path,
        args: list[str],
        *,
        timeout: float,
        expected_sha256: str | None,
    ) -> dict[str, Any]:
        if not script_path.is_file():
            raise ActionError(
                "EXECUTION_FAILED",
                "Registered script is missing",
                details={"script": script_path.name},
            )
        if expected_sha256 is not None:
            try:
                actual_sha256 = file_sha256(script_path)
            except OSError as exc:
                raise ActionError(
                    "EXECUTION_FAILED",
                    "Registered script could not be read",
                    details={"script": script_path.name},
                ) from exc
            if actual_sha256 != expected_sha256:
                raise ActionError(
                    "SCRIPT_INTEGRITY_ERROR",
                    "Registered script does not match the manifest sha256",
                    exit_code=6,
                    details={"script": script_path.name},
                )
        try:
            completed = subprocess.run(
                ["bash", str(script_path), *args],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
                shell=False,
                cwd=str(script_path.parent.parent),
            )
        except subprocess.TimeoutExpired as exc:
            raise ActionError(
                "TIMEOUT",
                "Script action timed out",
                exit_code=5,
                details={"timeout_seconds": timeout},
            ) from exc
        except OSError as exc:
            raise ActionError("EXECUTION_FAILED", "Script could not be started") from exc
        stdout_summary = clean_output(completed.stdout, 2048)
        stderr_summary = clean_output(completed.stderr, 2048)
        result = {
            "exit_code": completed.returncode,
            "stdout_summary": stdout_summary,
            "stderr_summary": stderr_summary,
            "script": script_path.name,
        }
        if completed.returncode != 0:
            raise ActionError(
                "SCRIPT_FAILED",
                "Script exited with a non-zero status",
                details=result,
            )
        return result


def _script_handler(
    script_path: Path,
    argv_builder: Callable[[ActionContext], list[str]],
    *,
    enabled: bool,
    expected_sha256: str | None = None,
    executor: ScriptExecutor | None = None,
) -> Callable[[ActionContext], dict[str, Any]]:
    script_executor = executor or LocalScriptExecutor()

    def handler(ctx: ActionContext) -> dict[str, Any]:
        if not enabled:
            raise ActionError(
                "FORBIDDEN_ACTION",
                "Production scripts are disabled by configuration",
                exit_code=4,
            )
        args = argv_builder(ctx)
        if not all(isinstance(item, str) for item in args):
            raise ActionError("VALIDATION_ERROR", "Script arguments must be strings", exit_code=2)
        return script_executor.run(
            script_path,
            args,
            timeout=ctx.timeout_seconds,
            expected_sha256=expected_sha256,
        )

    return handler


def _manifest_argv_builder(
    argv_spec: tuple[Any, ...],
) -> Callable[[ActionContext], list[str]]:
    def build(ctx: ActionContext) -> list[str]:
        args: list[str] = []
        params = ctx.params
        for item in argv_spec:
            if isinstance(item, str):
                args.append(item)
                continue
            if "when" in item:
                if params.get(item["when"]):
                    args.append(item["flag"])
                continue
            param = item["param"]
            if param not in params:
                continue
            value = params[param]
            if value is None or value is False or value == "":
                continue
            flag = item.get("flag")
            if flag:
                args.append(flag)
                if value is True:
                    continue
            if isinstance(value, bool):
                if not flag:
                    args.append("true" if value else "false")
                continue
            args.append(str(value))
        return args

    return build


def _runner_error(exc: RunnerError) -> ActionError:
    if exc.code in {"RUNNER_FORBIDDEN_TARGET", "RUNNER_FORBIDDEN"}:
        return ActionError(
            "FORBIDDEN_TARGET", exc.message, exit_code=4, details=exc.details
        )
    if exc.code == "RUNNER_INVALID_TARGET":
        return ActionError("VALIDATION_ERROR", exc.message, exit_code=2, details=exc.details)
    if exc.code == "RUNNER_TIMEOUT":
        return ActionError("TIMEOUT", exc.message, exit_code=5)
    return ActionError(
        "EXECUTION_FAILED",
        exc.message,
        exit_code=6,
        details={"runner_code": exc.code, **(exc.details if isinstance(exc.details, dict) else {})},
    )


def build_default_registry(
    settings: Settings | None = None,
    *,
    script_executor: ScriptExecutor | None = None,
) -> ActionRegistry:
    config = settings or Settings()
    registry = ActionRegistry()
    repository_root = Path(config.repository_root).resolve()
    scripts_dir = repository_root / "scripts"
    manifest: dict[str, ManifestScript] = {}
    if config.host_catalog:
        from aiops.infrastructure.host_catalog import load_host_catalog

        manifest = dict(load_host_catalog(catalog_path=config.host_catalog).actions)
    elif config.script_manifest:
        manifest = load_script_manifest(config.script_manifest)

    linux = LinuxRunner(
        allowed_hosts=config.linux_allowed_hosts,
        ssh_user=os.environ.get("AIOPS_SSH_USER") or None,
        ssh_key_path=os.environ.get("AIOPS_SSH_KEY_PATH") or None,
        known_hosts_path=config.ssh_known_hosts,
    )
    docker = DockerRunner(allowed_containers=config.docker_allowed_containers)
    kubernetes = KubernetesRunner(
        allowed_namespaces=config.k8s_allowed_namespaces,
        default_timeout=30,
    )

    service_schema = _closed_object(
        {"service": _param_string(max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.@:-]{0,127}$")},
        ["service"],
    )

    def linux_restart(ctx: ActionContext) -> dict[str, Any]:
        try:
            return linux.restart_service(ctx.target, ctx.params["service"], timeout=ctx.timeout_seconds)
        except RunnerError as exc:
            raise _runner_error(exc) from exc

    def linux_status(ctx: ActionContext) -> dict[str, Any]:
        try:
            return linux.service_status(ctx.target, ctx.params["service"], timeout=ctx.timeout_seconds)
        except RunnerError as exc:
            raise _runner_error(exc) from exc

    def linux_health(ctx: ActionContext) -> dict[str, Any]:
        try:
            status = linux.service_status(ctx.target, ctx.params["service"], timeout=15)
        except RunnerError:
            return {"healthy": False}
        return status

    registry.register(
        ActionDefinition(
            name="service.restart",
            description="Restart an allowlisted Linux systemd service (deterministic remediation action).",
            schema=service_schema,
            handler=linux_restart,
            timeout_seconds=30,
            risk_level="medium",
            requires_human=True,
            auto_execute=False,
            health_check=linux_health,
            category="linux",
        )
    )
    registry.register(
        ActionDefinition(
            name="service.status",
            description="Read the active state of an allowlisted Linux service.",
            schema=service_schema,
            handler=linux_status,
            timeout_seconds=15,
            risk_level="low",
            requires_human=False,
            auto_execute=True,
            read_only=True,
            deduplicate=False,
            category="linux",
        )
    )

    container_schema = _closed_object(
        {"container": _param_string(max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")},
        ["container"],
    )

    def docker_restart(ctx: ActionContext) -> dict[str, Any]:
        try:
            return docker.restart_container(ctx.params["container"], timeout=ctx.timeout_seconds)
        except RunnerError as exc:
            raise _runner_error(exc) from exc

    def docker_status(ctx: ActionContext) -> dict[str, Any]:
        try:
            return docker.container_status(ctx.params["container"], timeout=ctx.timeout_seconds)
        except RunnerError as exc:
            raise _runner_error(exc) from exc

    def docker_logs(ctx: ActionContext) -> dict[str, Any]:
        try:
            return docker.container_logs(
                ctx.params["container"],
                tail=ctx.params.get("tail", 100),
                timeout=ctx.timeout_seconds,
            )
        except RunnerError as exc:
            raise _runner_error(exc) from exc

    registry.register(
        ActionDefinition(
            name="docker.restart",
            description="Restart an allowlisted Docker container through the Docker runner.",
            schema=container_schema,
            handler=docker_restart,
            timeout_seconds=30,
            risk_level="medium",
            requires_human=True,
            auto_execute=False,
            category="docker",
        )
    )
    registry.register(
        ActionDefinition(
            name="docker.status",
            description="Read the status of an allowlisted Docker container.",
            schema=container_schema,
            handler=docker_status,
            timeout_seconds=15,
            risk_level="low",
            requires_human=False,
            auto_execute=True,
            read_only=True,
            deduplicate=False,
            category="docker",
        )
    )
    registry.register(
        ActionDefinition(
            name="docker.logs",
            description="Read bounded logs from an allowlisted Docker container.",
            schema=_closed_object(
                {
                    "container": _param_string(
                        max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$"
                    ),
                    "tail": {"type": "integer", "minimum": 1, "maximum": 1000},
                },
                ["container"],
            ),
            handler=docker_logs,
            timeout_seconds=15,
            risk_level="low",
            requires_human=False,
            auto_execute=True,
            read_only=True,
            deduplicate=False,
            category="docker",
        )
    )

    k8s_restart_schema = _closed_object(
        {
            "namespace": _param_string(max_length=63, pattern=r"^[a-z0-9]([-a-z0-9.]{0,61}[a-z0-9])?$"),
            "deployment": _param_string(max_length=253, pattern=r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$"),
        },
        ["namespace", "deployment"],
    )

    def k8s_restart(ctx: ActionContext) -> dict[str, Any]:
        try:
            return kubernetes.restart_deployment(
                ctx.params["namespace"],
                ctx.params["deployment"],
                timeout=ctx.timeout_seconds,
            )
        except RunnerError as exc:
            raise _runner_error(exc) from exc

    def k8s_status(ctx: ActionContext) -> dict[str, Any]:
        try:
            return kubernetes.deployment_status(
                ctx.params["namespace"],
                ctx.params["deployment"],
                timeout=ctx.timeout_seconds,
            )
        except RunnerError as exc:
            raise _runner_error(exc) from exc

    def k8s_logs(ctx: ActionContext) -> dict[str, Any]:
        try:
            return kubernetes.pod_logs(
                ctx.params["namespace"],
                ctx.params["pod"],
                tail=ctx.params.get("tail", 100),
                timeout=ctx.timeout_seconds,
            )
        except RunnerError as exc:
            raise _runner_error(exc) from exc

    registry.register(
        ActionDefinition(
            name="k8s.deployment.restart",
            description="Trigger a rolling restart of an allowlisted Kubernetes Deployment.",
            schema=k8s_restart_schema,
            handler=k8s_restart,
            timeout_seconds=30,
            risk_level="medium",
            requires_human=True,
            auto_execute=False,
            category="kubernetes",
        )
    )
    registry.register(
        ActionDefinition(
            name="k8s.deployment.status",
            description="Read replica readiness for an allowlisted Kubernetes Deployment.",
            schema=k8s_restart_schema,
            handler=k8s_status,
            timeout_seconds=15,
            risk_level="low",
            requires_human=False,
            auto_execute=True,
            read_only=True,
            deduplicate=False,
            category="kubernetes",
        )
    )
    registry.register(
        ActionDefinition(
            name="k8s.pod.logs",
            description="Read bounded logs from an allowlisted Kubernetes pod.",
            schema=_closed_object(
                {
                    "namespace": _param_string(
                        max_length=63, pattern=r"^[a-z0-9]([-a-z0-9.]{0,61}[a-z0-9])?$"
                    ),
                    "pod": _param_string(
                        max_length=253, pattern=r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$"
                    ),
                    "tail": {"type": "integer", "minimum": 1, "maximum": 1000},
                },
                ["namespace", "pod"],
            ),
            handler=k8s_logs,
            timeout_seconds=15,
            risk_level="low",
            requires_human=False,
            auto_execute=True,
            read_only=True,
            deduplicate=False,
            category="kubernetes",
        )
    )

    script_specs: list[tuple[str, str, dict[str, Any], Callable[[ActionContext], list[str]], str, float]] = [
        (
            "notify.send",
            "Send a notification through the notify.sh script.",
            _closed_object(
                {
                    "level": {"type": "string", "enum": ["info", "success", "warning", "error"]},
                    "title": {"type": "string", "minLength": 1, "maxLength": 200},
                    "content": {"type": "string", "minLength": 1, "maxLength": 5000},
                },
                ["level", "title", "content"],
            ),
            lambda ctx: [ctx.params["level"], ctx.params["title"], ctx.params["content"]],
            "low",
            15.0,
        ),
        (
            "deploy.run",
            "Run the deploy.sh script through the controlled wrapper.",
            _closed_object({"init": {"type": "boolean"}}),
            lambda ctx: ["--init"] if ctx.params.get("init") else [],
            "high",
            300.0,
        ),
        (
            "certbot.init",
            "Run the init-certbot.sh script.",
            _closed_object({"staging": {"type": "boolean"}}),
            lambda ctx: ["staging"] if ctx.params.get("staging") else [],
            "high",
            300.0,
        ),
        (
            "firewall.cloudflare_sync",
            "Run the ufw-cloudflare.sh script.",
            _closed_object({}, []),
            lambda ctx: [],
            "high",
            120.0,
        ),
        (
            "mihomo.upgrade",
            "Run the upgrade-mihomo.sh script.",
            _closed_object(
                {
                    "mihomo_version": {
                        "type": "string",
                        "pattern": r"^v?[0-9]+\.[0-9]+\.[0-9]+([-.][A-Za-z0-9]+)?$",
                    },
                    "ui_version": {
                        "type": "string",
                        "pattern": r"^v?[0-9]+\.[0-9]+\.[0-9]+([-.][A-Za-z0-9]+)?$",
                    },
                    "check_only": {"type": "boolean"},
                }
            ),
            lambda ctx: [
                item
                for key, flag in (("mihomo_version", "--mihomo"), ("ui_version", "--ui"))
                if ctx.params.get(key)
                for item in (flag, ctx.params[key])
            ]
            + (["--check-only"] if ctx.params.get("check_only") else []),
            "high",
            180.0,
        ),
    ]
    script_names = {
        "notify.send": "notify.sh",
        "deploy.run": "deploy.sh",
        "certbot.init": "init-certbot.sh",
        "firewall.cloudflare_sync": "ufw-cloudflare.sh",
        "mihomo.upgrade": "upgrade-mihomo.sh",
    }
    free_text = {
        "notify.send": frozenset({"title", "content"}),
    }
    for action_name, description, schema, argv_builder, risk, timeout in script_specs:
        script_name = script_names[action_name]
        entry = manifest.pop(action_name, None)
        expected_sha256: str | None = None
        if entry is not None:
            if entry.schema is not None or entry.argv is not None:
                raise ScriptManifestError(
                    f"manifest entry {action_name}: built-in action only accepts script/sha256/metadata overrides"
                )
            script_path = entry.script_path
            source_script = entry.reference
            action_description = entry.description or description
            timeout_seconds = entry.timeout_seconds if entry.timeout_seconds is not None else timeout
            risk_level = entry.risk_level or risk
            requires_human = (
                entry.requires_human
                if entry.requires_human is not None
                else risk_level in {"medium", "high", "critical"}
            )
            auto_execute = (
                entry.auto_execute if entry.auto_execute is not None else risk_level == "low"
            )
            read_only = entry.read_only if entry.read_only is not None else False
            deduplicate = entry.deduplicate if entry.deduplicate is not None else True
            category = entry.category or "script"
            action_free_text = (
                frozenset(entry.free_text_fields)
                if entry.free_text_fields is not None
                else free_text.get(action_name, frozenset())
            )
            expected_sha256 = entry.sha256
        else:
            script_path = scripts_dir / script_name
            source_script = f"scripts/{script_name}"
            action_description = description
            timeout_seconds = timeout
            risk_level = risk
            requires_human = risk in {"medium", "high", "critical"}
            auto_execute = risk == "low"
            read_only = False
            deduplicate = True
            category = "script"
            action_free_text = free_text.get(action_name, frozenset())
            rollback_action = None
            pre_check_action = None
            post_check_action = None
        if entry is not None:
            rollback_action = entry.rollback_action
            pre_check_action = entry.pre_check_action
            post_check_action = entry.post_check_action
        registry.register(
            ActionDefinition(
                name=action_name,
                description=action_description,
                schema=schema,
                handler=_script_handler(
                    script_path,
                    argv_builder,
                    enabled=config.prod_scripts_enabled,
                    expected_sha256=expected_sha256,
                    executor=script_executor,
                ),
                timeout_seconds=timeout_seconds,
                risk_level=risk_level,
                requires_human=requires_human,
                auto_execute=auto_execute,
                read_only=read_only,
                deduplicate=deduplicate,
                targets=None,
                free_text_fields=action_free_text,
                category=category,
                source_script=source_script,
                rollback_action=rollback_action,
                pre_check_action=pre_check_action,
                post_check_action=post_check_action,
                legacy_rollback_exempt=True,
            )
        )

    for action_name, entry in manifest.items():
        if entry.schema is None or entry.argv is None:
            raise ScriptManifestError(
                f"manifest entry {action_name}: custom action requires schema and argv"
            )
        risk_level = entry.risk_level or "medium"
        registry.register(
            ActionDefinition(
                name=entry.action,
                description=entry.description or f"Manifest-managed script {entry.reference}",
                schema=entry.schema,
                handler=_script_handler(
                    entry.script_path,
                    _manifest_argv_builder(entry.argv),
                    enabled=config.prod_scripts_enabled,
                    expected_sha256=entry.sha256,
                    executor=script_executor,
                ),
                timeout_seconds=entry.timeout_seconds if entry.timeout_seconds is not None else 30.0,
                risk_level=risk_level,
                requires_human=(
                    entry.requires_human
                    if entry.requires_human is not None
                    else risk_level in {"medium", "high", "critical"}
                ),
                auto_execute=(
                    entry.auto_execute if entry.auto_execute is not None else risk_level == "low"
                ),
                read_only=entry.read_only if entry.read_only is not None else False,
                deduplicate=entry.deduplicate if entry.deduplicate is not None else True,
                targets=None,
                free_text_fields=frozenset(entry.free_text_fields or ()),
                category=entry.category or "script",
                source_script=entry.reference,
                rollback_action=entry.rollback_action,
                pre_check_action=entry.pre_check_action,
                post_check_action=entry.post_check_action,
            )
        )

    return registry


def build_registry_with_runners(
    *,
    linux_runner: LinuxRunner | None = None,
    docker_runner: DockerRunner | None = None,
    k8s_runner: KubernetesRunner | None = None,
    settings: Settings | None = None,
) -> ActionRegistry:
    """Test/DI helper replacing runner instances while keeping the same schemas."""

    base = build_default_registry(settings)
    # The default registry closes over its runners. Re-registering with fakes is
    # intentionally explicit and restricted to tests/custom deployments.
    if linux_runner is not None or docker_runner is not None or k8s_runner is not None:
        overrides = {
            "service.restart": linux_runner,
            "service.status": linux_runner,
            "docker.restart": docker_runner,
            "docker.status": docker_runner,
            "docker.logs": docker_runner,
            "k8s.deployment.restart": k8s_runner,
            "k8s.deployment.status": k8s_runner,
            "k8s.pod.logs": k8s_runner,
        }
        for name, runner in overrides.items():
            if runner is None:
                continue
            definition = base.require(name)

            def make_handler(action_name: str, selected: Any) -> Callable[[ActionContext], dict[str, Any]]:
                def handler(ctx: ActionContext) -> dict[str, Any]:
                    params = ctx.params
                    try:
                        if action_name == "service.restart":
                            return selected.restart_service(
                                ctx.target, params["service"], timeout=ctx.timeout_seconds
                            )
                        if action_name == "service.status":
                            return selected.service_status(
                                ctx.target, params["service"], timeout=ctx.timeout_seconds
                            )
                        if action_name == "docker.restart":
                            return selected.restart_container(
                                params["container"], timeout=ctx.timeout_seconds
                            )
                        if action_name == "docker.status":
                            return selected.container_status(
                                params["container"], timeout=ctx.timeout_seconds
                            )
                        if action_name == "docker.logs":
                            return selected.container_logs(
                                params["container"],
                                tail=params.get("tail", 100),
                                timeout=ctx.timeout_seconds,
                            )
                        if action_name == "k8s.deployment.restart":
                            return selected.restart_deployment(
                                params["namespace"],
                                params["deployment"],
                                timeout=ctx.timeout_seconds,
                            )
                        if action_name == "k8s.deployment.status":
                            return selected.deployment_status(
                                params["namespace"],
                                params["deployment"],
                                timeout=ctx.timeout_seconds,
                            )
                        if action_name == "k8s.pod.logs":
                            return selected.pod_logs(
                                params["namespace"],
                                params["pod"],
                                tail=params.get("tail", 100),
                                timeout=ctx.timeout_seconds,
                            )
                    except RunnerError as exc:
                        raise _runner_error(exc) from exc
                    raise ActionError("EXECUTION_FAILED", "Runner action not implemented")

                return handler

            definition.handler = make_handler(name, runner)
            if name in {"service.restart", "docker.restart", "k8s.deployment.restart"}:
                def make_health(action_name: str, selected: Any) -> Callable[[ActionContext], Any]:
                    def health(ctx: ActionContext) -> dict[str, Any]:
                        try:
                            if action_name == "service.restart":
                                return selected.service_status(
                                    ctx.target, ctx.params["service"], timeout=15
                                )
                            if action_name == "docker.restart":
                                return selected.container_status(
                                    ctx.params["container"], timeout=15
                                )
                            return selected.deployment_status(
                                ctx.params["namespace"],
                                ctx.params["deployment"],
                                timeout=15,
                            )
                        except RunnerError:
                            return {"healthy": False}

                    return health

                definition.health_check = make_health(name, runner)
    return base
