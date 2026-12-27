"""User identities, API tokens, and role checks for the Incident API."""

from __future__ import annotations

import hashlib
import re
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from aiops.domain.errors import ApiError
from aiops.infrastructure.persistence.models import User, UserSession, UserToken
from aiops.infrastructure.passwords import PasswordHashError, validate_password_hash, verify_password
from aiops.application.platform_audit import record_platform_event
from aiops.infrastructure.security import as_utc, isoformat_z, utcnow

ROLES = ("viewer", "operator", "admin")
ROLE_LEVEL = {"viewer": 1, "operator": 2, "admin": 3}
USERNAME_RE = re.compile(r"^[a-z][a-z0-9_.-]{1,31}$")
ROLE_RE = re.compile(r"^(viewer|operator|admin)$")
MACHINE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
TOKEN_PREFIX = "aiops_"
MAX_TOKEN_LENGTH = 512
SESSION_PREFIX = "aiops_sid_"
SESSION_COOKIE_NAME = "aiops_admin_session"
MAX_SESSION_LENGTH = 256


@dataclass(frozen=True)
class Principal:
    username: str
    role: str
    auth_method: str
    user_id: str | None = None
    token_id: str | None = None
    display_name: str | None = None
    machine_scope: tuple[str, ...] = ()

    def has_role(self, minimum: str) -> bool:
        return ROLE_LEVEL.get(self.role, 0) >= ROLE_LEVEL[minimum]

    def to_dict(self) -> dict[str, Any]:
        return {
            "username": self.username,
            "role": self.role,
            "auth_method": self.auth_method,
            "user_id": self.user_id,
            "token_id": self.token_id,
            "display_name": self.display_name or self.username,
            "machine_scope": list(self.machine_scope),
        }


def require_role(principal: Principal, minimum: str) -> None:
    if minimum not in ROLE_LEVEL:
        raise ValueError(f"unknown role: {minimum}")
    if not principal.has_role(minimum):
        raise ApiError(
            "FORBIDDEN",
            f"Role {principal.role} cannot perform an operation requiring {minimum}",
            details={"required_role": minimum, "actual_role": principal.role},
        )


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate_token() -> str:
    return TOKEN_PREFIX + secrets.token_urlsafe(32)


def generate_session_token() -> str:
    return SESSION_PREFIX + secrets.token_urlsafe(32)


def _validate_username(username: str) -> str:
    text = username.strip().lower()
    if not USERNAME_RE.fullmatch(text):
        raise ApiError(
            "VALIDATION_ERROR",
            "username must match ^[a-z][a-z0-9_.-]{1,31}$",
        )
    return text


def _normalize_role(role: str) -> str:
    text = role.strip().lower()
    if not ROLE_RE.fullmatch(text):
        raise ApiError("VALIDATION_ERROR", f"role must be one of {list(ROLES)}")
    return text


def _normalize_machine_scope(scope: list[str] | None) -> list[str]:
    if scope is None:
        return []
    if not isinstance(scope, list):
        raise ApiError("VALIDATION_ERROR", "machine_scope must be a list of machine IDs")
    result: list[str] = []
    for item in scope:
        if not isinstance(item, str) or not MACHINE_ID_RE.fullmatch(item.strip().lower()):
            raise ApiError(
                "VALIDATION_ERROR",
                "machine_scope entries must match ^[a-z0-9][a-z0-9_.-]{0,63}$",
            )
        value = item.strip().lower()
        if value not in result:
            result.append(value)
    if len(result) > 64:
        raise ApiError("VALIDATION_ERROR", "machine_scope may contain at most 64 entries")
    return result


class UserService:
    def __init__(self, session: Session) -> None:
        self.session = session

    @staticmethod
    def user_to_dict(user: User) -> dict[str, Any]:
        return {
            "user_id": user.user_id,
            "username": user.username,
            "display_name": user.display_name,
            "role": user.role,
            "active": bool(user.active),
            "machine_scope": list(user.machine_scope or []),
            "created_at": isoformat_z(user.created_at),
            "updated_at": isoformat_z(user.updated_at),
        }

    @staticmethod
    def token_to_dict(token: UserToken) -> dict[str, Any]:
        return {
            "token_id": token.token_id,
            "user_id": token.user_id,
            "label": token.label,
            "token_prefix": token.token_prefix,
            "created_at": isoformat_z(token.created_at),
            "expires_at": isoformat_z(token.expires_at),
            "revoked_at": isoformat_z(token.revoked_at),
            "last_used_at": isoformat_z(token.last_used_at),
            "revoked": token.revoked_at is not None,
            "expired": bool(token.expires_at is not None and as_utc(token.expires_at) <= utcnow()),
        }

    def _get_user(self, user_id: str) -> User:
        user = self.session.scalar(select(User).where(User.user_id == user_id))
        if user is None:
            raise ApiError("NOT_FOUND", f"User not found: {user_id}")
        return user

    def list_users(self, *, limit: int = 50, offset: int = 0) -> dict[str, Any]:
        total = int(
            self.session.scalar(select(func.count()).select_from(User)) or 0
        )
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        rows = self.session.scalars(
            select(User)
            .order_by(User.created_at.asc(), User.id.asc())
            .offset(offset)
            .limit(limit)
        ).all()
        items = [self.user_to_dict(row) for row in rows]
        return {
            "items": items,
            "users": items,
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    def get_user(self, user_id: str) -> dict[str, Any]:
        return self.user_to_dict(self._get_user(user_id))

    def create_user(
        self,
        *,
        username: str,
        display_name: str | None,
        role: str,
        active: bool = True,
        machine_scope: list[str] | None = None,
        actor: Principal,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        clean_username = _validate_username(username)
        clean_role = _normalize_role(role)
        clean_scope = _normalize_machine_scope(machine_scope)
        exists = self.session.scalar(select(User).where(User.username == clean_username))
        if exists is not None:
            raise ApiError("CONFLICT", f"Username already exists: {clean_username}")
        now = utcnow()
        user = User(
            user_id=f"USR-{uuid.uuid4().hex[:10].upper()}",
            username=clean_username,
            display_name=(display_name or clean_username).strip() or clean_username,
            role=clean_role,
            active=bool(active),
            machine_scope=clean_scope,
            created_at=now,
            updated_at=now,
        )
        self.session.add(user)
        self.session.flush()
        event = record_platform_event(
            self.session,
            actor=actor.username,
            actor_role=actor.role,
            action="user_created",
            resource_type="user",
            resource_id=user.user_id,
            details={
                "username": user.username,
                "role": user.role,
                "active": user.active,
                "machine_scope": list(user.machine_scope or []),
            },
            request_id=request_id,
        )
        self.session.commit()
        data = self.user_to_dict(user)
        data.update({"user": self.user_to_dict(user), "audit_event_id": event.id, "idempotent": False})
        return data

    def update_user(
        self,
        user_id: str,
        *,
        display_name: str | None = None,
        role: str | None = None,
        active: bool | None = None,
        machine_scope: list[str] | None = None,
        actor: Principal,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        user = self._get_user(user_id)
        new_role = _normalize_role(role) if role is not None else user.role
        new_active = bool(active) if active is not None else bool(user.active)
        new_scope = (
            _normalize_machine_scope(machine_scope)
            if machine_scope is not None
            else list(user.machine_scope or [])
        )
        if user.active and user.role == "admin" and (not new_active or new_role != "admin"):
            others = int(
                self.session.scalar(
                    select(func.count())
                    .select_from(User)
                    .where(User.active.is_(True), User.role == "admin", User.user_id != user.user_id)
                )
                or 0
            )
            if others == 0:
                raise ApiError(
                    "CONFLICT",
                    "Cannot deactivate or demote the last active admin user",
                )
        changes: dict[str, Any] = {}
        if display_name is not None:
            clean_name = display_name.strip()
            if not clean_name:
                raise ApiError("VALIDATION_ERROR", "display_name must not be empty")
            if clean_name != user.display_name:
                changes["display_name"] = {"from": user.display_name, "to": clean_name}
                user.display_name = clean_name
        if new_role != user.role:
            changes["role"] = {"from": user.role, "to": new_role}
            user.role = new_role
        if new_active != bool(user.active):
            changes["active"] = {"from": bool(user.active), "to": new_active}
            user.active = new_active
        if new_scope != list(user.machine_scope or []):
            changes["machine_scope"] = {
                "from": list(user.machine_scope or []),
                "to": new_scope,
            }
            user.machine_scope = new_scope
        if not changes:
            data = self.user_to_dict(user)
            data.update({"user": self.user_to_dict(user), "idempotent": True})
            return data
        user.updated_at = utcnow()
        event = record_platform_event(
            self.session,
            actor=actor.username,
            actor_role=actor.role,
            action="user_updated",
            resource_type="user",
            resource_id=user.user_id,
            details={"username": user.username, "changes": changes},
            request_id=request_id,
        )
        self.session.commit()
        data = self.user_to_dict(user)
        data.update({"user": self.user_to_dict(user), "audit_event_id": event.id, "idempotent": False})
        return data

    def list_tokens(self, user_id: str) -> dict[str, Any]:
        self._get_user(user_id)
        rows = self.session.scalars(
            select(UserToken)
            .where(UserToken.user_id == user_id)
            .order_by(UserToken.created_at.desc(), UserToken.id.desc())
        ).all()
        items = [self.token_to_dict(row) for row in rows]
        return {"user_id": user_id, "items": items, "tokens": items, "total": len(items)}

    def create_token(
        self,
        user_id: str,
        *,
        label: str,
        expires_at: datetime | None,
        actor: Principal,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        user = self._get_user(user_id)
        if not user.active:
            raise ApiError("CONFLICT", "Cannot create a token for an inactive user")
        clean_label = label.strip()
        if not clean_label:
            raise ApiError("VALIDATION_ERROR", "label must not be empty")
        expiry = as_utc(expires_at) if expires_at is not None else None
        if expiry is not None and expiry <= utcnow():
            raise ApiError("VALIDATION_ERROR", "expires_at must be in the future")
        plaintext = generate_token()
        token_id = f"tok-{uuid.uuid4().hex[:16]}"
        token = UserToken(
            token_id=token_id,
            user_id=user.user_id,
            label=clean_label,
            token_hash=hash_token(plaintext),
            token_prefix=plaintext[: len(TOKEN_PREFIX) + 8],
            created_at=utcnow(),
            expires_at=expiry,
        )
        self.session.add(token)
        self.session.flush()
        event = record_platform_event(
            self.session,
            actor=actor.username,
            actor_role=actor.role,
            action="token_created",
            resource_type="user_token",
            resource_id=token.token_id,
            details={
                "user_id": user.user_id,
                "username": user.username,
                "label": token.label,
                "token_prefix": token.token_prefix,
                "expires_at": isoformat_z(token.expires_at),
            },
            request_id=request_id,
        )
        self.session.commit()
        data = self.token_to_dict(token)
        data.update(
            {
                "token": plaintext,
                "token_type": "Bearer",
                "user": self.user_to_dict(user),
                "audit_event_id": event.id,
                "idempotent": False,
                "warning": "Store this token securely; it will not be shown again.",
            }
        )
        return data

    def revoke_token(
        self,
        user_id: str,
        token_id: str,
        *,
        actor: Principal,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        user = self._get_user(user_id)
        token = self.session.scalar(
            select(UserToken).where(
                UserToken.user_id == user.user_id,
                UserToken.token_id == token_id,
            )
        )
        if token is None:
            raise ApiError("NOT_FOUND", f"Token not found: {token_id}")
        if token.revoked_at is not None:
            data = self.token_to_dict(token)
            data.update({"revoked": True, "idempotent": True})
            return data
        token.revoked_at = utcnow()
        event = record_platform_event(
            self.session,
            actor=actor.username,
            actor_role=actor.role,
            action="token_revoked",
            resource_type="user_token",
            resource_id=token.token_id,
            details={"user_id": user.user_id, "username": user.username, "label": token.label},
            request_id=request_id,
        )
        self.session.commit()
        data = self.token_to_dict(token)
        data.update({"revoked": True, "audit_event_id": event.id, "idempotent": False})
        return data

    def authenticate_token(
        self, token: str, *, now: datetime | None = None
    ) -> Principal | None:
        if not token or len(token) > MAX_TOKEN_LENGTH:
            return None
        token_row = self.session.scalar(
            select(UserToken).where(UserToken.token_hash == hash_token(token))
        )
        if token_row is None or token_row.revoked_at is not None:
            return None
        current = now or utcnow()
        if token_row.expires_at is not None and as_utc(token_row.expires_at) <= current:
            return None
        user = self.session.scalar(select(User).where(User.user_id == token_row.user_id))
        if user is None or not user.active:
            return None
        token_row.last_used_at = current
        return Principal(
            username=user.username,
            role=user.role,
            auth_method="user_token",
            user_id=user.user_id,
            token_id=token_row.token_id,
            display_name=user.display_name,
            machine_scope=tuple(user.machine_scope or []),
        )

    def login_admin(
        self,
        *,
        username: str,
        password: str,
        required_username: str,
        ttl_seconds: int,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        clean_username = str(username or "").strip().lower()
        expected_username = str(required_username or "").strip().lower()
        generic_error = ApiError(
            "UNAUTHENTICATED", "Invalid administrator username or password"
        )
        if not clean_username or clean_username != expected_username:
            raise generic_error
        user = self.session.scalar(select(User).where(User.username == clean_username))
        if (
            user is None
            or not user.active
            or user.role != "admin"
            or not verify_password(password, user.password_hash)
        ):
            raise generic_error
        now = utcnow()
        expires_at = now + timedelta(seconds=max(60, int(ttl_seconds)))
        plaintext = generate_session_token()
        session_row = UserSession(
            session_id=f"ses-{uuid.uuid4().hex[:20]}",
            user_id=user.user_id,
            session_hash=hash_token(plaintext),
            created_at=now,
            expires_at=expires_at,
        )
        self.session.add(session_row)
        self.session.flush()
        event = record_platform_event(
            self.session,
            actor=user.username,
            actor_role=user.role,
            action="admin_login",
            resource_type="admin_session",
            resource_id=session_row.session_id,
            details={
                "username": user.username,
                "expires_at": isoformat_z(expires_at),
            },
            request_id=request_id,
        )
        self.session.commit()
        principal = Principal(
            username=user.username,
            role=user.role,
            auth_method="admin_session",
            user_id=user.user_id,
            display_name=user.display_name,
            machine_scope=tuple(user.machine_scope or []),
        )
        return {
            "principal": principal,
            "session_token": plaintext,
            "expires_at": expires_at,
            "session_id": session_row.session_id,
            "audit_event_id": event.id,
        }

    def authenticate_session(
        self,
        session_token: str,
        *,
        required_username: str,
        now: datetime | None = None,
    ) -> Principal | None:
        if not session_token or len(session_token) > MAX_SESSION_LENGTH:
            return None
        session_row = self.session.scalar(
            select(UserSession).where(
                UserSession.session_hash == hash_token(session_token)
            )
        )
        if session_row is None or session_row.revoked_at is not None:
            return None
        current = now or utcnow()
        if as_utc(session_row.expires_at) <= current:
            return None
        user = self.session.scalar(
            select(User).where(User.user_id == session_row.user_id)
        )
        expected_username = str(required_username or "").strip().lower()
        if (
            user is None
            or not user.active
            or user.role != "admin"
            or user.username != expected_username
        ):
            return None
        return Principal(
            username=user.username,
            role=user.role,
            auth_method="admin_session",
            user_id=user.user_id,
            display_name=user.display_name,
            machine_scope=tuple(user.machine_scope or []),
        )

    def revoke_session(
        self,
        session_token: str | None,
        *,
        request_id: str | None = None,
    ) -> bool:
        if not session_token or len(session_token) > MAX_SESSION_LENGTH:
            return False
        session_row = self.session.scalar(
            select(UserSession).where(
                UserSession.session_hash == hash_token(session_token)
            )
        )
        if session_row is None:
            return False
        if session_row.revoked_at is not None:
            return False
        session_row.revoked_at = utcnow()
        user = self.session.scalar(
            select(User).where(User.user_id == session_row.user_id)
        )
        record_platform_event(
            self.session,
            actor=user.username if user is not None else "unknown",
            actor_role=user.role if user is not None else "unknown",
            action="admin_logout",
            resource_type="admin_session",
            resource_id=session_row.session_id,
            details={"username": user.username if user is not None else None},
            request_id=request_id,
        )
        self.session.commit()
        return True


def ensure_admin_account(
    session: Session,
    *,
    username: str,
    password_hash: str,
    display_name: str,
) -> dict[str, Any]:
    clean_username = _validate_username(username)
    try:
        validate_password_hash(password_hash)
    except PasswordHashError as exc:
        raise ValueError("admin password hash must be a valid scrypt hash") from exc
    clean_display_name = (display_name or "Administrator").strip() or "Administrator"
    now = utcnow()
    user = session.scalar(select(User).where(User.username == clean_username))
    created = False
    changed = False
    previous_hash = None
    if user is None:
        user = User(
            user_id=f"USR-{uuid.uuid4().hex[:10].upper()}",
            username=clean_username,
            display_name=clean_display_name[:256],
            role="admin",
            active=True,
            machine_scope=[],
            password_hash=password_hash,
            created_at=now,
            updated_at=now,
        )
        session.add(user)
        session.flush()
        created = True
        changed = True
    else:
        previous_hash = user.password_hash
        if user.password_hash != password_hash:
            user.password_hash = password_hash
            changed = True
        if user.role != "admin":
            user.role = "admin"
            changed = True
        if not user.active:
            user.active = True
            changed = True
        if changed:
            user.updated_at = now
            if previous_hash != password_hash:
                session.execute(
                    update(UserSession)
                    .where(
                        UserSession.user_id == user.user_id,
                        UserSession.revoked_at.is_(None),
                    )
                    .values(revoked_at=now)
                )
    if changed:
        record_platform_event(
            session,
            actor=clean_username,
            actor_role="admin",
            action="admin_bootstrapped" if created else "admin_credentials_synced",
            resource_type="user",
            resource_id=user.user_id,
            details={"username": clean_username},
        )
        session.commit()
    return UserService.user_to_dict(user)
