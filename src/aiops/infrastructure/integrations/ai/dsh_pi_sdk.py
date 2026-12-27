"""Python SDK backend for the local dsh-pi ops diagnosis agent."""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import threading
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator, Sequence

from aiops.infrastructure.security import redact_text
from aiops.infrastructure.integrations.ai.client import OpenClawError
from aiops.infrastructure.integrations.ai.dsh_pi import _secret_env_key, build_dsh_pi_prompt
from aiops.domain.dsh_pi import (
    DEFAULT_DSH_PI_PERMISSION_MODE,
    normalize_dsh_pi_permission_mode,
)

_ENV_LOCK = threading.Lock()
_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)```", re.IGNORECASE | re.DOTALL)
_QUOTA_CODES = frozenset(
    {"QUOTA", "ACCOUNT_QUOTA", "HTTP_402", "INSUFFICIENT_QUOTA", "BILLING_ERROR"}
)
_RATE_LIMIT_CODES = frozenset({"RATE_LIMIT", "HTTP_429"})
_QUOTA_RE = re.compile(
    r"quota|billing|credits?|insufficient[_\s-]*(?:balance|credit|quota)|"
    r"额度|余额不足|欠费",
    re.IGNORECASE,
)
_RATE_LIMIT_RE = re.compile(
    r"rate[\s_-]*limit|too[\s_-]+many[\s_-]+requests|\b429\b|限流",
    re.IGNORECASE,
)
logger = logging.getLogger("aiops.ai.dsh_pi_sdk")


def _sdk_env_overrides(*, home: str | None = None) -> dict[str, str]:
    """Return subprocess env overrides needed by the latest dsh-pi SDK launcher.

    Current dsh-pi builds use ``#!/usr/bin/env bun``. Containers and service
    managers often keep Bun installed under ``$HOME/.bun/bin`` without adding
    that directory to ``PATH``; prepend it when present.
    """

    parts = [
        item
        for item in (os.environ.get("PATH") or "").split(os.pathsep)
        if item
    ]
    candidates: list[str] = []
    bun_install = (os.environ.get("BUN_INSTALL") or "").strip()
    if bun_install:
        candidates.append(str(Path(bun_install).expanduser() / "bin"))
    homes: list[str] = []
    for value in (home, os.environ.get("HOME"), os.environ.get("USERPROFILE")):
        if value and value not in homes:
            homes.append(value)
    try:
        default_home = str(Path.home())
    except (KeyError, RuntimeError):
        default_home = ""
    if default_home and default_home not in homes:
        homes.append(default_home)
    for value in homes:
        candidates.append(str(Path(value).expanduser() / ".bun" / "bin"))
    bun_name = "bun.exe" if os.name == "nt" else "bun"
    for candidate in candidates:
        bun_path = Path(candidate) / bun_name
        if (
            bun_path.is_file()
            and os.access(bun_path, os.X_OK)
            and candidate not in parts
        ):
            parts.insert(0, candidate)
    return {"PATH": os.pathsep.join(parts)} if parts else {}


def _sdk_runtime_requirement_error(
    dsh_bin: str | None, env: dict[str, str]
) -> str | None:
    """Return an actionable startup error before spawning an unusable launcher."""

    if not dsh_bin:
        return None
    binary = Path(dsh_bin).expanduser()
    if not binary.is_file():
        return f"dsh-pi SDK binary not found: {dsh_bin}"
    try:
        first_line = (
            binary.read_bytes()[:512].decode("utf-8", "ignore").splitlines()[0]
        )
    except (OSError, IndexError):
        return None
    if not first_line.startswith("#!"):
        return None
    interpreter = first_line[2:].strip().split()
    if (
        len(interpreter) >= 2
        and interpreter[0] in {"/usr/bin/env", "/bin/env"}
        and interpreter[1] in {"bun", "bun.exe"}
    ):
        search_path = env.get("PATH", "")
        if not shutil.which("bun", path=search_path) and not shutil.which(
            "bun.exe", path=search_path
        ):
            return (
                "dsh-pi SDK startup failed: Bun executable was not found on PATH; "
                "add the Bun installation directory (for example $HOME/.bun/bin) "
                "to the triage worker PATH"
            )
    return None


def parse_model_routes(values: Sequence[str] | None) -> tuple[tuple[str, str], ...]:
    """Parse ``provider:model`` fallback route entries."""

    routes: list[tuple[str, str]] = []
    for raw in values or ():
        item = str(raw).strip()
        if not item:
            continue
        provider, separator, model = item.partition(":")
        provider = provider.strip()
        model = model.strip()
        if not separator or not provider or not model:
            raise ValueError(
                "AIOPS_DSH_PI_FALLBACK_MODELS entries must be provider:model"
            )
        routes.append((provider, model))
    return tuple(routes)


@contextmanager
def _scrubbed_aiops_env() -> Iterator[None]:
    """Hide AIOPS_* secret env vars while the SDK subprocess is launched.

    The Python SDK copies ``os.environ`` when it starts its child process and
    cannot remove keys via its overlay env dict, so remove them around start
    and restore them immediately afterwards. Provider credentials remain
    available through the explicitly configured DSH home.
    """

    with _ENV_LOCK:
        saved = {
            key: value
            for key, value in os.environ.items()
            if _secret_env_key(key)
        }
        for key in saved:
            os.environ.pop(key, None)
        try:
            yield
        finally:
            os.environ.update(saved)


def parse_diagnosis_json(text: str) -> dict[str, Any]:
    if not isinstance(text, str) or not text.strip():
        raise OpenClawError("AI_EMPTY_RESPONSE", "dsh-pi SDK returned an empty response")
    candidates = [text.strip()]
    candidates.extend(match.group(1).strip() for match in _FENCE_RE.finditer(text))
    decoder = json.JSONDecoder()
    for candidate in candidates:
        try:
            value = json.loads(candidate)
        except (json.JSONDecodeError, ValueError):
            value = None
        if isinstance(value, dict):
            return value
        start = candidate.find("{")
        while start >= 0:
            try:
                value, _end = decoder.raw_decode(candidate[start:])
            except (json.JSONDecodeError, ValueError):
                value = None
            if isinstance(value, dict):
                return value
            start = candidate.find("{", start + 1)
    raise OpenClawError(
        "AI_INVALID_OUTPUT", "dsh-pi SDK output did not contain a JSON object"
    )


def _turn_end_failure(result: Any) -> dict[str, Any] | None:
    """Return the structured turn/end failure, if the SDK exposes one."""

    events = getattr(result, "events", None)
    if not isinstance(events, list):
        return None
    for event in reversed(events):
        if not isinstance(event, dict) or event.get("type") != "turn/end":
            continue
        data = event.get("data")
        reason = data.get("reason") if isinstance(data, dict) else None
        if not isinstance(reason, dict) or reason.get("kind") != "error":
            continue
        failure = reason.get("error") or reason.get("failure")
        if isinstance(failure, dict):
            return failure
    return None


def _classify_failure(
    failure: dict[str, Any] | None,
    *,
    provider: str,
    model: str,
    fallback_message: str,
) -> OpenClawError:
    failure = failure or {}
    code = str(failure.get("code") or "").upper()
    status = failure.get("status")
    detail = redact_text(str(failure.get("message") or ""), max_length=300)
    combined = f"{code} {detail}"
    if code in _QUOTA_CODES or status == 402 or _QUOTA_RE.search(combined):
        error_code = "AI_QUOTA_EXHAUSTED"
        retryable = True
    elif code in _RATE_LIMIT_CODES or status == 429 or _RATE_LIMIT_RE.search(combined):
        error_code = "AI_RATE_LIMITED"
        retryable = True
    else:
        error_code = "AI_UPSTREAM_ERROR"
        retryable = False
    message = fallback_message
    details = ": ".join(part for part in (code, detail) if part)
    if details:
        message += f": {details}"
    return OpenClawError(
        error_code,
        message,
        upstream_status=status if isinstance(status, int) else None,
        retryable=retryable,
    )


class DshPiSdkClient:
    """dsh-pi diagnosis client backed by ``deepseek-harness-sdk``.

    The SDK drives the ``dsh-pi --profile sdk`` server over stdio JSON-RPC.
    The dsh-pi launcher mounts its SDK profile (host row, skills, SQLite
    sessions/credentials and saved provider catalog) without starting the TUI.
    """

    def __init__(
        self,
        *,
        dsh_home: str | None,
        profile: str = "sdk",
        patches: Sequence[str] | None = None,
        provider: str = "deepseek-official",
        model: str = "deepseek-v4-flash",
        fallback_routes: Sequence[tuple[str, str]] | None = None,
        reasoning_effort: str | None = None,
        max_tokens: int | None = None,
        dsh_bin: str | None = None,
        cwd: str | Path | None = None,
        timeout_seconds: float = 120.0,
        initialize_timeout_seconds: float = 30.0,
        max_output_bytes: int = 65536,
        allowed_actions: Sequence[str] | None = None,
        action_catalog: Sequence[dict[str, Any]] | None = None,
        permission_mode: str = "danger-full-access",
        harness_factory: Callable[[Any], Any] | None = None,
    ) -> None:
        self.dsh_home = dsh_home
        self.profile = profile or "sdk"
        self.patches = tuple(str(Path(path).expanduser()) for path in (patches or ()))
        self.provider = provider or "deepseek-official"
        self.model = model or "deepseek-v4-flash"
        self.fallback_routes = tuple(
            (str(item_provider).strip(), str(item_model).strip())
            for item_provider, item_model in (fallback_routes or ())
            if str(item_provider).strip() and str(item_model).strip()
        )
        self._routes = tuple(
            dict.fromkeys(((self.provider, self.model),) + self.fallback_routes)
        )
        self.reasoning_effort = reasoning_effort
        self.max_tokens = int(max_tokens) if max_tokens else None
        self.dsh_bin = dsh_bin
        self.cwd = str(Path(cwd or os.getcwd()).resolve())
        self.timeout_seconds = float(timeout_seconds)
        self.initialize_timeout_seconds = float(initialize_timeout_seconds)
        self.max_output_bytes = int(max_output_bytes)
        self.allowed_actions = list(allowed_actions or ())
        self.action_catalog = list(action_catalog or ())
        self.permission_mode = normalize_dsh_pi_permission_mode(
            permission_mode, default="danger-full-access"
        )
        self._harness_factory = harness_factory
        self._harness: Any | None = None
        self._harness_route: tuple[str, str] | None = None
        self._configured_permission_key: tuple[Any, ...] | None = None
        self._harness_key: tuple[Any, ...] | None = None
        self._approval_handler: Callable[[dict[str, Any]], str] | None = None
        self._request_stop = threading.Event()
        self._request_thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self.last_route: tuple[str, str] | None = None
        self.last_fallback_used = False
        self.last_usage: dict[str, int] | None = None

    def configure_permission(
        self,
        *,
        incident_id: str,
        permission_mode: str | None = None,
        approval_handler: Callable[[dict[str, Any]], str] | None = None,
    ) -> None:
        """Configure the per-incident permission mode and one-shot approval handler."""

        self.permission_mode = normalize_dsh_pi_permission_mode(
            permission_mode,
            default=DEFAULT_DSH_PI_PERMISSION_MODE,
        )
        self._approval_handler = approval_handler
        self._configured_permission_key = (
            incident_id,
            self.permission_mode,
            approval_handler,
        )
        if self._harness is not None:
            self._reset_harness()

    def _build_harness(self) -> Any:
        if not self.dsh_home:
            raise OpenClawError(
                "AI_UPSTREAM_ERROR", "dsh-pi SDK home is not configured"
            )
        if self._harness_factory is not None:
            return self._harness_factory(self)
        sdk_env = _sdk_env_overrides()
        sdk_env["DSH_PERMISSION_MODE"] = self.permission_mode
        requirement_error = _sdk_runtime_requirement_error(self.dsh_bin, sdk_env)
        if requirement_error:
            raise OpenClawError(
                "AI_UPSTREAM_ERROR", requirement_error, retryable=False
            )
        try:
            from deepseek_harness import DeepSeekHarness
        except ImportError as exc:
            raise OpenClawError(
                "AI_UPSTREAM_ERROR",
                "DeepSeek Harness Python SDK is not installed",
            ) from exc
        with _scrubbed_aiops_env():
            harness = DeepSeekHarness(
                provider=self.provider,
                model=self.model,
                reasoning_effort=self.reasoning_effort,
                max_tokens=self.max_tokens,
                cwd=self.cwd,
                dsh_bin=(
                    str(Path(self.dsh_bin).expanduser().resolve())
                    if self.dsh_bin
                    else None
                ),
                profile=self.profile,
                patches=self.patches,
                dsh_home=self.dsh_home,
                env=sdk_env,
                approval_requests=bool(self._approval_handler),
                initialize_timeout_seconds=self.initialize_timeout_seconds,
                request_timeout_seconds=self.timeout_seconds,
                shutdown_timeout_seconds=1.0,
            )
            harness.start()
        if self._approval_handler is not None:
            self._start_request_handler(harness)
        return harness

    @staticmethod
    def _handle_runtime_request(
        request: Any,
        handler: Callable[[dict[str, Any]], str],
    ) -> dict[str, Any] | None:
        method = getattr(request, "method", "")
        if method != "approval/request":
            return None
        payload = getattr(request, "payload", {})
        try:
            outcome = handler(payload if isinstance(payload, dict) else {})
        except Exception:  # noqa: BLE001 - fail closed on handler errors
            outcome = "rejected"
        if outcome not in {"allowed-once", "rejected", "cancelled"}:
            outcome = "rejected"
        return {"outcome": outcome}

    def _start_request_handler(self, harness: Any) -> None:
        client = getattr(harness, "client", None)
        if client is None or not callable(getattr(client, "next_request", None)):
            return
        handler = self._approval_handler
        if handler is None:
            return
        stop = threading.Event()
        self._request_stop = stop

        def loop() -> None:
            while not stop.is_set():
                try:
                    request = client.next_request()
                except Exception:  # noqa: BLE001 - runtime closed
                    return
                method = getattr(request, "method", "")
                if method == "approval/request":
                    response = self._handle_runtime_request(request, handler)
                    try:
                        client.respond(getattr(request, "id", None), response)
                    except Exception:  # noqa: BLE001
                        return
                else:
                    try:
                        client.respond_error(
                            getattr(request, "id", None),
                            code=-32601,
                            message="Unsupported client request",
                        )
                    except Exception:  # noqa: BLE001
                        return

        thread = threading.Thread(
            target=loop, name="aiops-dsh-sdk-requests", daemon=True
        )
        self._request_thread = thread
        thread.start()

    def _ensure_harness(self) -> Any:
        route = (self.provider, self.model)
        harness_key = (
            route,
            self._configured_permission_key,
            self.permission_mode,
            self._approval_handler,
        )
        if self._harness is not None and self._harness_key != harness_key:
            self._reset_harness()
        if self._harness is None:
            self._harness = self._build_harness()
            self._harness_route = route
            self._harness_key = harness_key
        return self._harness

    def _reset_harness(self) -> None:
        harness = self._harness
        thread = self._request_thread
        self._request_stop.set()
        self._harness = None
        self._harness_route = None
        self._harness_key = None
        self._request_thread = None
        if harness is not None:
            try:
                harness.close()
            except Exception:
                pass
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=0.5)

    def close(self) -> None:
        with self._lock:
            self._reset_harness()

    def __enter__(self) -> "DshPiSdkClient":
        return self

    def __exit__(self, _exc_type, _exc, _tb) -> None:
        self.close()

    def _run_harness(self, prompt: str) -> Any:
        try:
            harness = self._ensure_harness()
        except OpenClawError:
            raise
        except Exception as exc:  # noqa: BLE001 - invalid route/model or SDK start failure
            self._reset_harness()
            detail = redact_text(str(exc), max_length=300)
            raise OpenClawError(
                "AI_UPSTREAM_ERROR",
                f"dsh-pi SDK startup failed ({self.provider}/{self.model}): "
                f"{type(exc).__name__}" + (f": {detail}" if detail else ""),
                retryable=True,
            ) from exc
        executor = ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="aiops-dsh-sdk"
        )
        future = executor.submit(harness.run, prompt)
        try:
            return future.result(timeout=self.timeout_seconds)
        except FutureTimeout as exc:
            self._reset_harness()
            raise OpenClawError(
                "AI_TIMEOUT", "dsh-pi SDK diagnosis timed out", retryable=True
            ) from exc
        except Exception as exc:  # noqa: BLE001 - normalize SDK failures
            self._reset_harness()
            detail = redact_text(str(exc), max_length=300)
            error = _classify_failure(
                {"code": type(exc).__name__, "message": detail},
                provider=self.provider,
                model=self.model,
                fallback_message=(
                    f"dsh-pi SDK invocation failed ({self.provider}/{self.model})"
                ),
            )
            if error.code == "AI_UPSTREAM_ERROR":
                raise OpenClawError(
                    "AI_UPSTREAM_ERROR",
                    f"dsh-pi SDK invocation failed: {type(exc).__name__}"
                    + (f": {detail}" if detail else ""),
                    retryable=True,
                ) from exc
            raise error from exc
        finally:
            executor.shutdown(wait=False, cancel_futures=True)

    def _diagnosis_from_result(self, result: Any) -> dict[str, Any]:
        finish_reason = getattr(result, "finish_reason", None)
        if finish_reason not in (None, "completed"):
            failure = _turn_end_failure(result)
            if failure is not None:
                raise _classify_failure(
                    failure,
                    provider=self.provider,
                    model=self.model,
                    fallback_message=(
                        f"dsh-pi SDK turn finished with reason {finish_reason} "
                        f"({self.provider}/{self.model})"
                    ),
                )
            detail = redact_text(
                str(getattr(result, "final_response", "") or ""), max_length=300
            )
            raise OpenClawError(
                "AI_UPSTREAM_ERROR",
                f"dsh-pi SDK turn finished with reason {finish_reason} "
                f"({self.provider}/{self.model})"
                + (f": {detail}" if detail else ""),
                retryable=True,
            )
        text = getattr(result, "final_response", "")
        if len(str(text).encode("utf-8")) > self.max_output_bytes:
            raise OpenClawError(
                "AI_UPSTREAM_ERROR", "dsh-pi SDK output exceeded maximum size"
            )
        return parse_diagnosis_json(text)

    def request_diagnosis(self, ai_input: dict[str, Any]) -> dict[str, Any]:
        prompt = build_dsh_pi_prompt(
            ai_input,
            allowed_actions=self.allowed_actions,
            action_catalog=self.action_catalog,
        )
        with self._lock:
            self.last_route = None
            self.last_fallback_used = False
            self.last_usage = None
            for index, (provider, model) in enumerate(self._routes):
                self.provider = provider
                self.model = model
                try:
                    result = self._run_harness(prompt)
                    output = self._diagnosis_from_result(result)
                    self.last_route = (provider, model)
                    self.last_fallback_used = index > 0
                    self.last_usage = _extract_usage(getattr(result, "usage", None))
                    return output
                except OpenClawError as exc:
                    self._reset_harness()
                    if index + 1 >= len(self._routes):
                        raise
                    next_provider, next_model = self._routes[index + 1]
                    logger.warning(
                        "dsh-pi model route failed provider=%s model=%s code=%s; "
                        "falling back to provider=%s model=%s",
                        provider,
                        model,
                        getattr(exc, "code", "unknown"),
                        next_provider,
                        next_model,
                    )
            raise OpenClawError("AI_UPSTREAM_ERROR", "No dsh-pi model route configured")


def _extract_usage(usage: Any) -> dict[str, int] | None:
    if usage is None:
        return None
    if isinstance(usage, dict):
        source: dict[str, Any] = usage
    else:
        source = {
            key: getattr(usage, key)
            for key in (
                "input_tokens",
                "output_tokens",
                "prompt_tokens",
                "completion_tokens",
                "total_tokens",
            )
            if hasattr(usage, key)
        }
    input_tokens = source.get("input_tokens", source.get("prompt_tokens", 0))
    output_tokens = source.get("output_tokens", source.get("completion_tokens", 0))
    total_tokens = source.get("total_tokens", 0)
    try:
        numbers = {
            "input_tokens": max(0, int(input_tokens or 0)),
            "output_tokens": max(0, int(output_tokens or 0)),
            "total_tokens": max(0, int(total_tokens or 0)),
        }
    except (TypeError, ValueError):
        return None
    if not any(numbers.values()):
        return None
    return numbers
