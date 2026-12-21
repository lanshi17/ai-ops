"""Authentication helpers, hashing, HMAC verification, and redaction."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
from datetime import datetime, timezone
from typing import Any


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def isoformat_z(value: datetime | None) -> str | None:
    if value is None:
        return None
    text = as_utc(value).isoformat(timespec="microseconds")
    return text.replace("+00:00", "Z")


def parse_datetime(value: str | datetime | None) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return as_utc(value)
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"Invalid ISO-8601 datetime: {value}") from exc
    return as_utc(parsed)


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def params_hash(params: Any) -> str:
    """Canonical approved-params digest used to bind approvals."""

    digest = hashlib.sha256(canonical_json(params if params is not None else {}).encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


def normalize_params_hash(value: str) -> str:
    text = str(value).strip().lower()
    if text.startswith("sha256:"):
        hexpart = text[7:]
    else:
        hexpart = text
    if not re.fullmatch(r"[0-9a-f]{64}", hexpart):
        raise ValueError("approved_params_hash must be sha256:<64 hex characters>")
    return f"sha256:{hexpart}"


def constant_time_equal(left: str | None, right: str | None) -> bool:
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    if left == "" or right == "":
        return False
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


def new_request_id() -> str:
    return f"req-{secrets.token_hex(8)}"


def sign_callback(secret: str, timestamp: str | int, raw_body: bytes | str) -> str:
    body = raw_body.encode("utf-8") if isinstance(raw_body, str) else raw_body
    message = str(timestamp).encode("utf-8") + b"." + body
    return hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


def verify_callback_signature(
    secret: str | None,
    timestamp: str | None,
    raw_body: bytes,
    signature: str | None,
    *,
    tolerance_seconds: int = 300,
    now: datetime | None = None,
) -> tuple[bool, str | None, str | None]:
    """Verify notification-hub style HMAC signature.

    Returns (ok, error_code, message). Never returns or logs the secret.
    """

    if not secret:
        return False, "CALLBACK_NOT_CONFIGURED", "Callback secret is not configured"
    if not timestamp:
        return False, "CALLBACK_TIMESTAMP_INVALID", "Missing callback timestamp"
    try:
        timestamp_int = int(str(timestamp).strip())
    except (TypeError, ValueError):
        return False, "CALLBACK_TIMESTAMP_INVALID", "Invalid callback timestamp"
    current = now or utcnow()
    if abs(int(as_utc(current).timestamp()) - timestamp_int) > int(tolerance_seconds):
        return False, "CALLBACK_TIMESTAMP_INVALID", "Callback timestamp outside allowed window"
    if not signature:
        return False, "CALLBACK_SIGNATURE_INVALID", "Missing callback signature"
    provided = signature.strip()
    if provided.lower().startswith("sha256="):
        provided = provided[7:]
    expected = sign_callback(secret, str(timestamp).strip(), raw_body)
    if not constant_time_equal(provided.lower(), expected):
        return False, "CALLBACK_SIGNATURE_INVALID", "Callback signature verification failed"
    return True, None, None


_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(secret|token|password|passwd|credential|authorization|api[_-]?key|private[_-]?key|session|cookie)"
)
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{4,}")
_KV_SECRET_RE = re.compile(
    r"(?i)\b(secret|token|password|passwd|api[_-]?key|authorization)\b(\s*[:=]\s*)([^\s,;\"']+)"
)
_HEX_SECRET_RE = re.compile(r"\b[0-9a-fA-F]{32,}\b")
_KNOWN_TOKEN_RE = re.compile(r"\b(?:sk|ghp|gho|glpat|xox[baprs])[-_][A-Za-z0-9_-]{8,}\b")


def redact_text(value: Any, *, max_length: int | None = None) -> str:
    text = "" if value is None else str(value)
    text = _BEARER_RE.sub("Bearer [REDACTED]", text)
    text = _KV_SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", text)
    text = _KNOWN_TOKEN_RE.sub("[REDACTED]", text)
    text = _HEX_SECRET_RE.sub("[REDACTED_HEX]", text)
    if max_length is not None and len(text) > max_length:
        text = text[: max(0, max_length - 14)] + "...[TRUNCATED]"
    return text


def redact_data(
    value: Any,
    *,
    max_string: int = 4096,
    max_depth: int = 8,
    max_items: int = 200,
    _depth: int = 0,
) -> Any:
    """Recursively redact secrets and cap structure sizes."""

    if _depth > max_depth:
        return "[TRUNCATED_DEPTH]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return redact_text(value, max_length=max_string)
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= max_items:
                result["_truncated"] = True
                break
            key_text = str(key)
            if _SENSITIVE_KEY_RE.search(key_text):
                result[key_text] = "[REDACTED]"
            else:
                result[key_text] = redact_data(
                    item,
                    max_string=max_string,
                    max_depth=max_depth,
                    max_items=max_items,
                    _depth=_depth + 1,
                )
        return result
    if isinstance(value, (list, tuple, set)):
        items = list(value)
        if len(items) > max_items:
            items = items[:max_items]
            truncated = True
        else:
            truncated = False
        result_list = [
            redact_data(
                item,
                max_string=max_string,
                max_depth=max_depth,
                max_items=max_items,
                _depth=_depth + 1,
            )
            for item in items
        ]
        if truncated:
            result_list.append("[TRUNCATED]")
        return result_list
    return redact_text(value, max_length=max_string)

