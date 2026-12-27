"""Identity, authentication and user/token API router."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy.orm import Session

from aiops.infrastructure.config import Settings
from aiops.domain.errors import ApiError
from aiops.application.identity import SESSION_COOKIE_NAME, Principal, UserService
from aiops.contracts.schemas import AdminLoginRequest, TokenCreate, UserCreate, UserUpdate
from aiops.infrastructure.security import isoformat_z


def build_identity_router(
    *,
    authenticate,
    require_role,
    _request_id,
    _request_is_https,
    get_session,
) -> APIRouter:
    router = APIRouter()
    # ---------------------------------------------------------------- identity/users

    @router.post("/api/v1/auth/login")
    def admin_login(
        payload: AdminLoginRequest,
        request: Request,
        response: Response,
    ) -> dict[str, Any]:
        config: Settings = request.app.state.settings
        if not config.admin_username or not config.admin_password_hash:
            raise ApiError(
                "AUTH_NOT_CONFIGURED",
                "Dashboard administrator login is not configured",
            )
        session: Session = request.app.state.session_factory()
        try:
            result = UserService(session).login_admin(
                username=payload.username,
                password=payload.password,
                required_username=config.admin_username,
                ttl_seconds=config.session_ttl_seconds,
                request_id=_request_id(request),
            )
        finally:
            session.close()
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=result["session_token"],
            max_age=config.session_ttl_seconds,
            path="/",
            httponly=True,
            samesite="lax",
            secure=_request_is_https(request),
        )
        response.headers["Cache-Control"] = "no-store"
        body = result["principal"].to_dict()
        body["expires_at"] = isoformat_z(result["expires_at"])
        return body

    @router.post("/api/v1/auth/logout")
    def admin_logout(request: Request, response: Response) -> dict[str, Any]:
        cookie_token = request.cookies.get(SESSION_COOKIE_NAME)
        if cookie_token:
            session: Session = request.app.state.session_factory()
            try:
                UserService(session).revoke_session(
                    cookie_token, request_id=_request_id(request)
                )
            finally:
                session.close()
        response.delete_cookie(
            key=SESSION_COOKIE_NAME,
            path="/",
            httponly=True,
            samesite="lax",
            secure=_request_is_https(request),
        )
        response.headers["Cache-Control"] = "no-store"
        return {"ok": True}

    @router.get("/api/v1/auth/whoami")
    def whoami(
        response: Response,
        principal: Principal = Depends(authenticate),
    ) -> dict[str, Any]:
        response.headers["Cache-Control"] = "no-store"
        return principal.to_dict()

    @router.post("/api/v1/users")
    def create_user(
        payload: UserCreate,
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        require_role(principal, "admin")
        return UserService(session).create_user(
            username=payload.username,
            display_name=payload.display_name,
            role=payload.role,
            active=payload.active,
            machine_scope=payload.machine_scope,
            actor=principal,
            request_id=_request_id(request),
        )

    @router.get("/api/v1/users")
    def list_users(
        principal: Principal = Depends(authenticate),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        require_role(principal, "admin")
        return UserService(session).list_users(limit=limit, offset=offset)

    @router.get("/api/v1/users/{user_id}")
    def get_user(
        user_id: str,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        require_role(principal, "admin")
        return UserService(session).get_user(user_id)

    @router.patch("/api/v1/users/{user_id}")
    def update_user(
        user_id: str,
        payload: UserUpdate,
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        require_role(principal, "admin")
        fields = payload.model_fields_set
        return UserService(session).update_user(
            user_id,
            display_name=payload.display_name if "display_name" in fields else None,
            role=payload.role if "role" in fields else None,
            active=payload.active if "active" in fields else None,
            machine_scope=payload.machine_scope if "machine_scope" in fields else None,
            actor=principal,
            request_id=_request_id(request),
        )

    @router.get("/api/v1/users/{user_id}/tokens")
    def list_user_tokens(
        user_id: str,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        require_role(principal, "admin")
        return UserService(session).list_tokens(user_id)

    @router.post("/api/v1/users/{user_id}/tokens")
    def create_user_token(
        user_id: str,
        payload: TokenCreate,
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        require_role(principal, "admin")
        return UserService(session).create_token(
            user_id,
            label=payload.label,
            expires_at=payload.expires_at,
            actor=principal,
            request_id=_request_id(request),
        )

    @router.delete("/api/v1/users/{user_id}/tokens/{token_id}")
    def revoke_user_token(
        user_id: str,
        token_id: str,
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        require_role(principal, "admin")
        return UserService(session).revoke_token(
            user_id,
            token_id,
            actor=principal,
            request_id=_request_id(request),
        )


    return router
