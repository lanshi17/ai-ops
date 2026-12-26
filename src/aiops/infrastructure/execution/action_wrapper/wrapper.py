"""Action Wrapper implementing CONTRACT-ACTION-WRAPPER v1."""

from __future__ import annotations

import hashlib
import json
import re
import sys
import time
from typing import Any

from jsonschema import Draft202012Validator

from aiops.infrastructure.config import Settings
from aiops.infrastructure.execution.runners.base import RunnerError, clean_output, run_with_timeout
from aiops.infrastructure.security import canonical_json, redact_data
from aiops.infrastructure.execution.action_wrapper.idempotency import ActionIdempotencyStore
from aiops.infrastructure.execution.action_wrapper.machine_router import MachineActionRouter, build_machine_router
from aiops.infrastructure.execution.action_wrapper.registry import ActionContext, ActionDefinition, ActionError, ActionRegistry, _runner_error, build_default_registry

EXIT_OK = 0
EXIT_VALIDATION = 2
EXIT_UNKNOWN_ACTION = 3
EXIT_FORBIDDEN_TARGET = 4
EXIT_TIMEOUT = 5
EXIT_EXECUTION_FAILED = 6
EXIT_IDEMPOTENCY = 7
EXIT_CANCELLED = 8

TOP_LEVEL_FIELDS = {"incident_id", "action", "target", "params"}
SHELL_METACHAR_RE = re.compile(r"[;&|`$<>\"'\\\n\r\t(){}\[\]*?!~]")
ACTION_NAME_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
INCIDENT_ID_RE = re.compile(r"^[^\s\x00-\x1f\x7f]{1,128}$")
TARGET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,255}$")


class WrapperFailure(Exception):
    def __init__(self, code: str, message: str, exit_code: int, details: Any = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.exit_code = exit_code
        self.details = details


class ActionWrapper:
    def __init__(
        self,
        registry: ActionRegistry | None = None,
        *,
        settings: Settings | None = None,
        idempotency_store: ActionIdempotencyStore | None = None,
        allowed_targets: tuple[str, ...] | set[str] | None = None,
        machine_router: MachineActionRouter | None = None,
        ssh_factory: Any | None = None,
    ) -> None:
        self.settings = settings or Settings()
        self.machine_router = machine_router
        if (
            self.machine_router is None
            and registry is None
            and self.settings.machine_registry
        ):
            self.machine_router = build_machine_router(
                self.settings,
                ssh_factory=ssh_factory,
            )
        self.registry = registry or build_default_registry(self.settings)
        effective_targets = set(
            allowed_targets if allowed_targets is not None else self.settings.allowed_targets
        )
        if self.machine_router is not None:
            effective_targets |= set(self.machine_router.config.identifiers())
        self.allowed_targets = frozenset(effective_targets)
        self.idempotency_store = idempotency_store
        if self.idempotency_store is None and self.settings.action_state_db_path:
            self.idempotency_store = ActionIdempotencyStore(
                self.settings.action_state_db_path
            )
        prune = getattr(self.idempotency_store, "prune_finished", None)
        if callable(prune):
            prune(self.settings.action_state_retention_days)

    def _output(
        self,
        *,
        success: bool,
        incident_id: str,
        action: str,
        target: str,
        result: dict[str, Any] | None = None,
        error: dict[str, Any] | None = None,
        duration_ms: int = 0,
    ) -> dict[str, Any]:
        return {
            "success": success,
            "incident_id": incident_id,
            "action": action,
            "target": target,
            "result": result if result is not None else {},
            "error": error,
            "duration_ms": int(duration_ms),
        }

    def _fail_output(
        self,
        failure: WrapperFailure,
        *,
        incident_id: str,
        action: str,
        target: str,
        started: float,
        result: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any], int]:
        error: dict[str, Any] = {"code": failure.code, "message": failure.message}
        if failure.details is not None:
            error["details"] = redact_data(failure.details)
        output = self._output(
            success=False,
            incident_id=incident_id,
            action=action,
            target=target,
            result=redact_data(result or {}),
            error=error,
            duration_ms=(time.perf_counter() - started) * 1000,
        )
        return output, failure.exit_code

    @staticmethod
    def _validate_top_level(payload: Any) -> tuple[str, str, str, dict[str, Any]]:
        if not isinstance(payload, dict):
            raise WrapperFailure("VALIDATION_ERROR", "Input must be a JSON object", EXIT_VALIDATION)
        keys = set(payload)
        if keys != TOP_LEVEL_FIELDS:
            missing = sorted(TOP_LEVEL_FIELDS - keys)
            extra = sorted(keys - TOP_LEVEL_FIELDS)
            raise WrapperFailure(
                "VALIDATION_ERROR",
                "Input fields must be exactly incident_id, action, target, params",
                EXIT_VALIDATION,
                details={"missing": missing, "extra": extra},
            )
        incident_id = payload.get("incident_id")
        action = payload.get("action")
        target = payload.get("target")
        params = payload.get("params")
        if not isinstance(incident_id, str) or not INCIDENT_ID_RE.fullmatch(incident_id):
            raise WrapperFailure("VALIDATION_ERROR", "incident_id is invalid", EXIT_VALIDATION)
        if not isinstance(action, str) or not ACTION_NAME_RE.fullmatch(action):
            raise WrapperFailure("VALIDATION_ERROR", "action is invalid", EXIT_VALIDATION)
        if not isinstance(target, str) or not TARGET_RE.fullmatch(target):
            raise WrapperFailure(
                "VALIDATION_ERROR", "target is invalid or contains unsafe characters", EXIT_VALIDATION
            )
        if SHELL_METACHAR_RE.search(target):
            raise WrapperFailure(
                "VALIDATION_ERROR", "target contains shell metacharacters", EXIT_VALIDATION
            )
        if not isinstance(params, dict):
            raise WrapperFailure("VALIDATION_ERROR", "params must be an object", EXIT_VALIDATION)
        return incident_id, action, target, params

    def _check_unsafe_values(
        self,
        value: Any,
        *,
        path: str,
        free_text_fields: frozenset[str],
    ) -> None:
        if isinstance(value, str):
            if "\x00" in value:
                raise WrapperFailure(
                    "VALIDATION_ERROR", "String contains NUL byte", EXIT_VALIDATION,
                    details={"path": path},
                )
            is_free_text = path in free_text_fields or path.split(".", 1)[0] in free_text_fields
            if is_free_text:
                return
            if SHELL_METACHAR_RE.search(value) or any(ord(c) < 32 or ord(c) == 127 for c in value):
                raise WrapperFailure(
                    "VALIDATION_ERROR",
                    "String contains shell metacharacters or control characters",
                    EXIT_VALIDATION,
                    details={"path": path},
                )
        elif isinstance(value, dict):
            for key, item in value.items():
                self._check_unsafe_values(
                    item,
                    path=f"{path}.{key}" if path else str(key),
                    free_text_fields=free_text_fields,
                )
        elif isinstance(value, list):
            for index, item in enumerate(value):
                self._check_unsafe_values(
                    item,
                    path=f"{path}[{index}]",
                    free_text_fields=free_text_fields,
                )

    def _validate_action(
        self, action: str, target: str, params: dict[str, Any]
    ) -> tuple[ActionDefinition, Any | None]:
        machine = None
        definition: ActionDefinition | None = None
        if self.machine_router is not None:
            machine = self.machine_router.resolve(target)
        if machine is not None:
            if not machine.enabled:
                raise WrapperFailure(
                    "FORBIDDEN_TARGET",
                    f"Target machine is disabled: {machine.machine_id}",
                    EXIT_FORBIDDEN_TARGET,
                    details={"machine_id": machine.machine_id},
                )
            routing = self.machine_router.routing_for(machine)
            if routing is not None and action in routing.actions:
                definition = routing.registry.get(action)
            if definition is None:
                global_definition = self.registry.get(action)
                if (
                    global_definition is not None
                    and global_definition.source_script is not None
                ):
                    raise WrapperFailure(
                        "UNKNOWN_ACTION",
                        f"Action is not registered for machine {machine.machine_id}: {action}",
                        EXIT_UNKNOWN_ACTION,
                        details={"machine_id": machine.machine_id},
                    )
                definition = global_definition
            if definition is None:
                raise WrapperFailure(
                    "UNKNOWN_ACTION",
                    f"Action is not registered: {action}",
                    EXIT_UNKNOWN_ACTION,
                )
            if definition.targets is not None and (
                target not in definition.targets
                and machine.address not in definition.targets
            ):
                raise WrapperFailure(
                    "FORBIDDEN_TARGET",
                    "Target is not allowlisted for this action",
                    EXIT_FORBIDDEN_TARGET,
                )
        else:
            if target not in self.allowed_targets:
                raise WrapperFailure(
                    "FORBIDDEN_TARGET",
                    "Target is not allowlisted for this action",
                    EXIT_FORBIDDEN_TARGET,
                )
            definition = self.registry.get(action)
            if definition is None:
                raise WrapperFailure(
                    "UNKNOWN_ACTION",
                    f"Action is not registered: {action}",
                    EXIT_UNKNOWN_ACTION,
                )
            if definition.targets is not None and target not in definition.targets:
                raise WrapperFailure(
                    "FORBIDDEN_TARGET",
                    "Target is not allowlisted for this action",
                    EXIT_FORBIDDEN_TARGET,
                )
        validator = Draft202012Validator(definition.schema)
        errors = sorted(validator.iter_errors(params), key=lambda item: list(item.path))
        if errors:
            first = errors[0]
            raise WrapperFailure(
                "VALIDATION_ERROR",
                "params failed Action schema validation",
                EXIT_VALIDATION,
                details={
                    "path": ".".join(str(part) for part in first.path),
                    "reason": first.message[:300],
                },
            )
        self._check_unsafe_values(
            params, path="", free_text_fields=definition.free_text_fields
        )
        return definition, machine

    @staticmethod
    def _request_hash(incident_id: str, action: str, target: str, params: dict[str, Any]) -> str:
        material = canonical_json(
            {
                "incident_id": incident_id,
                "action": action,
                "target": target,
                "params": params,
            }
        )
        return hashlib.sha256(material.encode("utf-8")).hexdigest()

    @staticmethod
    def _idempotency_key(request_hash: str) -> str:
        return f"action:{request_hash}"

    def execute(
        self,
        payload: Any,
        *,
        raise_on_error: bool = False,
        cancel_event: Any = None,
    ) -> tuple[dict[str, Any], int]:
        started = time.perf_counter()
        incident_id = ""
        action = ""
        target = ""
        active_idem_key: str | None = None
        active_dedup = False
        if isinstance(payload, dict):
            incident_id = payload.get("incident_id") if isinstance(payload.get("incident_id"), str) else ""
            action = payload.get("action") if isinstance(payload.get("action"), str) else ""
            target = payload.get("target") if isinstance(payload.get("target"), str) else ""
        try:
            incident_id, action, target, params = self._validate_top_level(payload)
            definition, machine = self._validate_action(action, target, params)
            if (
                not definition.read_only
                and definition.risk_level in {"high", "critical"}
                and not definition.rollback_action
                and not definition.legacy_rollback_exempt
            ):
                raise WrapperFailure(
                    "ROLLBACK_NOT_DEFINED",
                    "High-risk write action requires a paired rollback_action before execution",
                    EXIT_VALIDATION,
                )
            if cancel_event is not None and cancel_event.is_set():
                raise WrapperFailure(
                    "CANCELLED",
                    "Action was cancelled before execution",
                    EXIT_CANCELLED,
                )
            idempotency_target = machine.machine_id if machine is not None else target
            request_hash = self._request_hash(
                incident_id, action, idempotency_target, params
            )
            idem_key = self._idempotency_key(request_hash)
            decision = None
            if definition.deduplicate and self.idempotency_store is not None:
                decision = self.idempotency_store.begin(idem_key, request_hash)
                if decision.outcome == "completed" and decision.response is not None:
                    stored = dict(decision.response)
                    result = dict(stored.get("result") or {})
                    result["duplicate"] = True
                    stored["result"] = result
                    return stored, int(decision.exit_code if decision.exit_code is not None else 0)
                if decision.outcome == "in_progress":
                    failure = WrapperFailure(
                        "ACTION_IN_PROGRESS",
                        "An identical action is already in progress",
                        EXIT_IDEMPOTENCY,
                    )
                    result, exit_code = self._fail_output(
                        failure,
                        incident_id=incident_id,
                        action=action,
                        target=target,
                        started=started,
                    )
                    return result, exit_code
                active_idem_key = idem_key
                active_dedup = True

            ctx = ActionContext(
                incident_id=incident_id,
                action=action,
                target=machine.address if machine is not None else target,
                params=params,
                timeout_seconds=float(definition.timeout_seconds),
                definition=definition,
            )

            def invoke() -> dict[str, Any] | None:
                try:
                    return definition.handler(ctx)
                except RunnerError as exc:
                    mapped = _runner_error(exc)
                    raise WrapperFailure(
                        mapped.code, mapped.message, mapped.exit_code, mapped.details
                    ) from exc
                except ActionError as exc:
                    raise WrapperFailure(
                        exc.code, exc.message, exc.exit_code, exc.details
                    ) from exc
                except TimeoutError as exc:
                    raise WrapperFailure("TIMEOUT", "Action timed out", EXIT_TIMEOUT) from exc

            try:
                raw_result = run_with_timeout(
                    invoke, float(definition.timeout_seconds), action
                )
            except RunnerError as exc:
                if exc.code == "RUNNER_TIMEOUT":
                    raise WrapperFailure("TIMEOUT", "Action timed out", EXIT_TIMEOUT) from exc
                raise
            if raw_result is None:
                raw_result = {}
            if not isinstance(raw_result, dict):
                raise WrapperFailure(
                    "EXECUTION_FAILED",
                    "Action handler must return a JSON object",
                    EXIT_EXECUTION_FAILED,
                )
            sanitized_result = redact_data(raw_result)

            if definition.health_check is not None:
                try:
                    health = run_with_timeout(
                        lambda: definition.health_check(ctx),
                        float(definition.timeout_seconds),
                        f"{action}-health",
                    )
                except Exception as exc:  # noqa: BLE001 - health failures are policy failures
                    health = {"healthy": False, "error": type(exc).__name__}
                if not isinstance(health, dict):
                    health = {"healthy": bool(health)}
                health = redact_data(health)
                sanitized_result["health_check"] = health
                if health.get("healthy") is not True:
                    failure = WrapperFailure(
                        "HEALTH_CHECK_FAILED",
                        "Action completed but health check did not pass",
                        EXIT_EXECUTION_FAILED,
                        details={"health_check": health},
                    )
                    output, exit_code = self._fail_output(
                        failure,
                        incident_id=incident_id,
                        action=action,
                        target=target,
                        started=started,
                        result=sanitized_result,
                    )
                    if definition.deduplicate and self.idempotency_store is not None:
                        self.idempotency_store.finish(
                            idem_key,
                            status="completed",
                            response=output,
                            exit_code=exit_code,
                        )
                    return output, exit_code

            output = self._output(
                success=True,
                incident_id=incident_id,
                action=action,
                target=target,
                result=sanitized_result,
                error=None,
                duration_ms=(time.perf_counter() - started) * 1000,
            )
            if definition.deduplicate and self.idempotency_store is not None:
                self.idempotency_store.finish(
                    idem_key,
                    status="completed",
                    response=output,
                    exit_code=EXIT_OK,
                )
                active_idem_key = None
            return output, EXIT_OK
        except WrapperFailure as failure:
            output, exit_code = self._fail_output(
                failure,
                incident_id=incident_id,
                action=action,
                target=target,
                started=started,
            )
            if active_dedup and active_idem_key and self.idempotency_store is not None:
                try:
                    self.idempotency_store.finish(
                        active_idem_key,
                        status="completed",
                        response=output,
                        exit_code=exit_code,
                    )
                except Exception:
                    pass
            return output, exit_code
        except Exception as exc:  # noqa: BLE001 - CLI must always emit JSON
            failure = WrapperFailure(
                "INTERNAL_ERROR", f"Unexpected wrapper error: {type(exc).__name__}", EXIT_EXECUTION_FAILED
            )
            output, exit_code = self._fail_output(
                failure,
                incident_id=incident_id,
                action=action,
                target=target,
                started=started,
            )
            if active_dedup and active_idem_key and self.idempotency_store is not None:
                try:
                    self.idempotency_store.finish(
                        active_idem_key,
                        status="completed",
                        response=output,
                        exit_code=exit_code,
                    )
                except Exception:
                    pass
            return output, exit_code

    def catalog(self) -> dict[str, Any]:
        """Return Action metadata, including machine-specific registrations."""

        data: dict[str, Any] = {"actions": self.registry.describe()}
        if self.machine_router is not None:
            data["machines"] = self.machine_router.describe()
            data["machine_actions"] = self.machine_router.describe_machine_actions()
        else:
            data["machines"] = []
            data["machine_actions"] = []
        return data

    def execute_stdin(
        self, raw: str, *, cancel_event: Any = None
    ) -> tuple[dict[str, Any], int]:
        try:
            payload = json.loads(raw) if raw.strip() else None
        except json.JSONDecodeError:
            failure = WrapperFailure("VALIDATION_ERROR", "Input is not valid JSON", EXIT_VALIDATION)
            return self._fail_output(
                failure, incident_id="", action="", target="", started=time.perf_counter()
            )
        return self.execute(payload, cancel_event=cancel_event)

    def validate_payload(self, payload: Any) -> tuple[dict[str, Any], int]:
        """Validate an Action request without executing handlers or mutating state."""

        started = time.perf_counter()
        incident_id = ""
        action = ""
        target = ""
        if isinstance(payload, dict):
            incident_id = (
                payload.get("incident_id")
                if isinstance(payload.get("incident_id"), str)
                else ""
            )
            action = payload.get("action") if isinstance(payload.get("action"), str) else ""
            target = payload.get("target") if isinstance(payload.get("target"), str) else ""
        try:
            incident_id, action, target, params = self._validate_top_level(payload)
            definition, machine = self._validate_action(action, target, params)
            result = {
                "valid": True,
                "would_execute": False,
                "action": definition.name,
                "machine_id": machine.machine_id if machine is not None else None,
                "risk_level": definition.risk_level,
                "requires_human": definition.requires_human,
                "auto_execute": definition.auto_execute,
                "read_only": definition.read_only,
                "deduplicate": definition.deduplicate,
                "timeout_seconds": definition.timeout_seconds,
                "category": definition.category,
                "source_script": definition.source_script,
            }
            output = self._output(
                success=True,
                incident_id=incident_id,
                action=action,
                target=target,
                result=redact_data(result),
                error=None,
                duration_ms=(time.perf_counter() - started) * 1000,
            )
            return output, EXIT_OK
        except WrapperFailure as failure:
            return self._fail_output(
                failure,
                incident_id=incident_id,
                action=action,
                target=target,
                started=started,
            )
        except Exception as exc:  # noqa: BLE001 - CLI must always emit JSON
            failure = WrapperFailure(
                "INTERNAL_ERROR",
                f"Unexpected wrapper error: {type(exc).__name__}",
                EXIT_EXECUTION_FAILED,
            )
            return self._fail_output(
                failure,
                incident_id=incident_id,
                action=action,
                target=target,
                started=started,
            )

    def validate_stdin(self, raw: str) -> tuple[dict[str, Any], int]:
        try:
            payload = json.loads(raw) if raw.strip() else None
        except json.JSONDecodeError:
            failure = WrapperFailure("VALIDATION_ERROR", "Input is not valid JSON", EXIT_VALIDATION)
            return self._fail_output(
                failure, incident_id="", action="", target="", started=time.perf_counter()
            )
        return self.validate_payload(payload)


def format_single_json(output: dict[str, Any]) -> str:
    return json.dumps(output, ensure_ascii=False, separators=(",", ":"))
