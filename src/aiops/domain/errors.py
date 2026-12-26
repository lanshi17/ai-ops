"""Stable platform error codes and API error payloads."""

from __future__ import annotations

from typing import Any


ERROR_STATUS: dict[str, int] = {
    "VALIDATION_ERROR": 422,
    "UNAUTHENTICATED": 401,
    "FORBIDDEN": 403,
    "NOT_FOUND": 404,
    "INCIDENT_NOT_FOUND": 404,
    "MACHINE_NOT_FOUND": 404,
    "JOB_NOT_FOUND": 404,
    "JOB_LEASE_INVALID": 409,
    "JOB_LEASE_EXPIRED": 409,
    "JOB_STATE_INVALID": 409,
    "MAINTENANCE_WINDOW_NOT_FOUND": 404,
    "MACHINE_DISABLED": 409,
    "MACHINE_MANIFEST_UNAVAILABLE": 503,
    "UNKNOWN_ACTION_ID": 404,
    "METHOD_NOT_ALLOWED": 405,
    "CONFLICT": 409,
    "INVALID_STATE_TRANSITION": 409,
    "INCIDENT_ALREADY_CLOSED": 409,
    "APPROVAL_EXPIRED": 409,
    "APPROVAL_BINDING_MISMATCH": 409,
    "APPROVAL_ALREADY_DECIDED": 409,
    "IDEMPOTENCY_CONFLICT": 409,
    "HEALTH_CHECK_FAILED": 409,
    "ACTION_ALREADY_DECIDED": 409,
    "RESOLUTION_EVIDENCE_REQUIRED": 400,
    "UNSUPPORTED_DECISION": 400,
    "WEBHOOK_INVALID": 400,
    "BAD_REQUEST": 400,
    "CALLBACK_SIGNATURE_INVALID": 401,
    "CALLBACK_TIMESTAMP_INVALID": 401,
    "CALLBACK_NOT_CONFIGURED": 503,
    "AUTH_NOT_CONFIGURED": 503,
    "REQUEST_TOO_LARGE": 413,
    "RATE_LIMITED": 429,
    "INTERNAL_ERROR": 500,
    "NOT_IMPLEMENTED": 501,
    "AI_INVALID_OUTPUT": 422,
    "AI_UNKNOWN_ACTION": 422,
    "AI_TIMEOUT": 504,
    "AI_UPSTREAM_ERROR": 502,
    "AI_EMPTY_RESPONSE": 502,
    "FORBIDDEN_ACTION": 403,
}


class ApiError(Exception):
    """Application error with a stable code and HTTP status."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        status_code: int | None = None,
        details: Any = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code or ERROR_STATUS.get(code, 500)
        self.details = details

    def payload(self, request_id: str) -> dict[str, Any]:
        body: dict[str, Any] = {
            "code": self.code,
            "message": self.message,
            "request_id": request_id,
        }
        if self.details is not None:
            body["details"] = self.details
        return body


def error_payload(
    code: str,
    message: str,
    request_id: str,
    *,
    details: Any = None,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "code": code,
        "message": message,
        "request_id": request_id,
    }
    if details is not None:
        body["details"] = details
    return body
