"""Python SDK backend for the local dsh-pi ops diagnosis agent."""

from __future__ import annotations

import json
import os
import re
import threading
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator, Sequence

from ..security import redact_text
from .client import OpenClawError
from .dsh_pi import _secret_env_key, build_dsh_pi_prompt

_ENV_LOCK = threading.Lock()
_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)```", re.IGNORECASE | re.DOTALL)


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
        reasoning_effort: str | None = None,
        max_tokens: int | None = None,
        dsh_bin: str | None = None,
        cwd: str | Path | None = None,
        timeout_seconds: float = 120.0,
        initialize_timeout_seconds: float = 30.0,
        max_output_bytes: int = 65536,
        allowed_actions: Sequence[str] | None = None,
        action_catalog: Sequence[dict[str, Any]] | None = None,
        harness_factory: Callable[[Any], Any] | None = None,
    ) -> None:
        self.dsh_home = dsh_home
        self.profile = profile or "sdk"
        self.patches = tuple(str(Path(path).expanduser()) for path in (patches or ()))
        self.provider = provider or "deepseek-official"
        self.model = model or "deepseek-v4-flash"
        self.reasoning_effort = reasoning_effort
        self.max_tokens = int(max_tokens) if max_tokens else None
        self.dsh_bin = dsh_bin
        self.cwd = str(Path(cwd or os.getcwd()).resolve())
        self.timeout_seconds = float(timeout_seconds)
        self.initialize_timeout_seconds = float(initialize_timeout_seconds)
        self.max_output_bytes = int(max_output_bytes)
        self.allowed_actions = list(allowed_actions or ())
        self.action_catalog = list(action_catalog or ())
        self._harness_factory = harness_factory
        self._harness: Any | None = None
        self._lock = threading.Lock()

    def _build_harness(self) -> Any:
        if not self.dsh_home:
            raise OpenClawError(
                "AI_UPSTREAM_ERROR", "dsh-pi SDK home is not configured"
            )
        if self._harness_factory is not None:
            return self._harness_factory(self)
        try:
            from deepseek_harness import DeepSeekHarness, DeepSeekHarnessConfig
        except ImportError as exc:
            raise OpenClawError(
                "AI_UPSTREAM_ERROR",
                "DeepSeek Harness Python SDK is not installed",
            ) from exc
        config = DeepSeekHarnessConfig(
            dsh_home=self.dsh_home,
            profile=self.profile,
            patches=self.patches,
            dsh_bin=self.dsh_bin,
            cwd=self.cwd,
            provider=self.provider,
            model=self.model,
            reasoning_effort=self.reasoning_effort,
            max_tokens=self.max_tokens,
            initialize_timeout_seconds=self.initialize_timeout_seconds,
            request_timeout_seconds=self.timeout_seconds,
            shutdown_timeout_seconds=1.0,
        )
        with _scrubbed_aiops_env():
            harness = DeepSeekHarness(config)
            harness.start()
        return harness

    def _ensure_harness(self) -> Any:
        if self._harness is None:
            self._harness = self._build_harness()
        return self._harness

    def _reset_harness(self) -> None:
        harness = self._harness
        self._harness = None
        if harness is not None:
            try:
                harness.close()
            except Exception:
                pass

    def close(self) -> None:
        with self._lock:
            self._reset_harness()

    def __enter__(self) -> "DshPiSdkClient":
        return self

    def __exit__(self, _exc_type, _exc, _tb) -> None:
        self.close()

    def request_diagnosis(self, ai_input: dict[str, Any]) -> dict[str, Any]:
        prompt = build_dsh_pi_prompt(
            ai_input,
            allowed_actions=self.allowed_actions,
            action_catalog=self.action_catalog,
        )
        with self._lock:
            harness = self._ensure_harness()
            executor = ThreadPoolExecutor(
                max_workers=1, thread_name_prefix="aiops-dsh-sdk"
            )
            future = executor.submit(harness.run, prompt)
            try:
                result = future.result(timeout=self.timeout_seconds)
            except FutureTimeout as exc:
                self._reset_harness()
                executor.shutdown(wait=False, cancel_futures=True)
                raise OpenClawError(
                    "AI_TIMEOUT", "dsh-pi SDK diagnosis timed out", retryable=True
                ) from exc
            except Exception as exc:  # noqa: BLE001 - normalize SDK failures
                self._reset_harness()
                detail = redact_text(str(exc), max_length=300)
                raise OpenClawError(
                    "AI_UPSTREAM_ERROR",
                    f"dsh-pi SDK invocation failed: {type(exc).__name__}"
                    + (f": {detail}" if detail else ""),
                    retryable=True,
                ) from exc
            finally:
                executor.shutdown(wait=False, cancel_futures=True)
        finish_reason = getattr(result, "finish_reason", None)
        if finish_reason not in (None, "completed"):
            raise OpenClawError(
                "AI_UPSTREAM_ERROR",
                f"dsh-pi SDK turn finished with reason {finish_reason}",
            )
        text = getattr(result, "final_response", "")
        if len(str(text).encode("utf-8")) > self.max_output_bytes:
            raise OpenClawError(
                "AI_UPSTREAM_ERROR", "dsh-pi SDK output exceeded maximum size"
            )
        return parse_diagnosis_json(text)
