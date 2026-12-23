from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from aiops.api import create_app
from aiops.identity import SESSION_COOKIE_NAME
from aiops.passwords import (
    PasswordHashError,
    hash_password,
    verify_password,
)

from conftest import (
    TEST_ADMIN_PASSWORD,
    TEST_ADMIN_PASSWORD_HASH,
    TEST_ADMIN_USERNAME,
    TEST_API_TOKEN,
    create_incident,
    make_settings,
)


def admin_settings(tmp_path: Path, **overrides):
    options = {
        "admin_username": TEST_ADMIN_USERNAME,
        "admin_password_hash": TEST_ADMIN_PASSWORD_HASH,
        "admin_display_name": "Test Admin",
    }
    options.update(overrides)
    return make_settings(tmp_path, **options)


def test_password_hash_roundtrip_and_invalid_inputs():
    encoded = hash_password("a-long-test-password", salt=b"0123456789abcdef")
    assert encoded.startswith("scrypt$16384$8$1$")
    assert verify_password("a-long-test-password", encoded)
    assert not verify_password("wrong-password", encoded)
    with pytest.raises(PasswordHashError):
        hash_password("")
    assert not verify_password("anything", "not-a-hash")
    assert not verify_password("anything", None)


def test_admin_configuration_fails_closed(tmp_path):
    with pytest.raises(RuntimeError, match="must be set together"):
        create_app(make_settings(tmp_path, admin_username="root"))
    with pytest.raises(RuntimeError, match="must be set together"):
        create_app(
            make_settings(tmp_path, admin_password_hash=TEST_ADMIN_PASSWORD_HASH)
        )
    with pytest.raises(RuntimeError, match="valid scrypt password hash"):
        create_app(
            make_settings(
                tmp_path,
                admin_username="root",
                admin_password_hash="scrypt$invalid",
            )
        )


def test_admin_session_login_logout_cookie_and_actor_binding(tmp_path):
    settings = admin_settings(tmp_path)
    app = create_app(settings)
    try:
        with TestClient(app) as client:
            wrong = client.post(
                "/api/v1/auth/login",
                json={"username": TEST_ADMIN_USERNAME, "password": "wrong-password"},
            )
            assert wrong.status_code == 401
            assert wrong.json()["code"] == "UNAUTHENTICATED"
            assert client.cookies.get(SESSION_COOKIE_NAME) in (None, "")

            login = client.post(
                "/api/v1/auth/login",
                json={
                    "username": TEST_ADMIN_USERNAME,
                    "password": TEST_ADMIN_PASSWORD,
                },
            )
            assert login.status_code == 200, login.text
            body = login.json()
            assert body["username"] == TEST_ADMIN_USERNAME
            assert body["role"] == "admin"
            assert body["auth_method"] == "admin_session"
            assert body["display_name"] == "Test Admin"
            set_cookie = login.headers["set-cookie"]
            assert f"{SESSION_COOKIE_NAME}=" in set_cookie
            assert "HttpOnly" in set_cookie
            assert "SameSite=lax" in set_cookie
            assert "Path=/" in set_cookie
            raw_cookie = client.cookies.get(SESSION_COOKIE_NAME)
            assert raw_cookie and raw_cookie.startswith("aiops_sid_")
            assert TEST_ADMIN_PASSWORD not in login.text
            assert TEST_ADMIN_PASSWORD_HASH not in login.text

            whoami = client.get("/api/v1/auth/whoami")
            assert whoami.status_code == 200
            assert whoami.json()["auth_method"] == "admin_session"
            assert whoami.headers["cache-control"] == "no-store"
            assert client.get("/api/v1/incidents").status_code == 200

            incident = create_incident(client, {}, fingerprint="fp-admin-session")
            incident_id = incident["incident_id"]
            spoofed = client.post(
                f"/api/v1/incidents/{incident_id}/ack",
                json={"request_id": "ack-spoof", "operator": "someone-else"},
            )
            assert spoofed.status_code == 403
            assert spoofed.json()["code"] == "FORBIDDEN"
            ack = client.post(
                f"/api/v1/incidents/{incident_id}/ack",
                json={"request_id": "ack-admin-session", "note": "session actor"},
            )
            assert ack.status_code == 200, ack.text
            timeline = client.get(
                f"/api/v1/incidents/{incident_id}/timeline"
            ).json()["events"]
            assert timeline[-1]["operator"] == TEST_ADMIN_USERNAME

            users = client.get("/api/v1/users")
            assert users.status_code == 200
            user_text = users.text
            assert TEST_ADMIN_USERNAME in user_text
            assert "password_hash" not in user_text
            assert TEST_ADMIN_PASSWORD not in user_text

            audit = client.get("/api/v1/audit/platform")
            assert audit.status_code == 200
            actions = {item["action"] for item in audit.json()["items"]}
            assert "admin_bootstrapped" in actions
            assert "admin_login" in actions
            assert TEST_ADMIN_PASSWORD not in audit.text
            assert raw_cookie not in audit.text

            db_path = Path(settings.database_url.removeprefix("sqlite:///"))
            with sqlite3.connect(db_path) as connection:
                user_rows = connection.execute("SELECT * FROM users").fetchall()
                session_rows = connection.execute(
                    "SELECT session_hash, revoked_at FROM user_sessions"
                ).fetchall()
            user_dump = json.dumps(user_rows)
            session_dump = json.dumps(session_rows)
            assert TEST_ADMIN_PASSWORD not in user_dump
            assert raw_cookie not in session_dump
            assert any(
                isinstance(value, str) and value.startswith("scrypt$")
                for row in user_rows
                for value in row
            )

            logout = client.post("/api/v1/auth/logout")
            assert logout.status_code == 200
            assert logout.json() == {"ok": True}
            assert "Max-Age=0" in logout.headers["set-cookie"]
            assert client.get("/api/v1/auth/whoami").status_code == 401
            with sqlite3.connect(db_path) as connection:
                revoked = connection.execute(
                    "SELECT revoked_at FROM user_sessions WHERE session_hash != ''"
                ).fetchall()
            assert any(row[0] is not None for row in revoked)
            audit_after = client.get(
                "/api/v1/audit/platform", headers={"Authorization": f"Bearer {TEST_API_TOKEN}"}
            )
            assert audit_after.status_code == 200
            actions_after = {item["action"] for item in audit_after.json()["items"]}
            assert "admin_logout" in actions_after
    finally:
        app.state.engine.dispose()


def test_admin_session_expiry_inactive_and_non_admin_rejected(tmp_path):
    settings = admin_settings(tmp_path)
    app = create_app(settings)
    db_path = Path(settings.database_url.removeprefix("sqlite:///"))
    try:
        with TestClient(app) as client:
            login = client.post(
                "/api/v1/auth/login",
                json={"username": TEST_ADMIN_USERNAME, "password": TEST_ADMIN_PASSWORD},
            )
            assert login.status_code == 200
            with sqlite3.connect(db_path) as connection:
                connection.execute(
                    "UPDATE user_sessions SET expires_at = ? WHERE revoked_at IS NULL",
                    ("2000-01-01T00:00:00+00:00",),
                )
            assert client.get("/api/v1/auth/whoami").status_code == 401

            login = client.post(
                "/api/v1/auth/login",
                json={"username": TEST_ADMIN_USERNAME, "password": TEST_ADMIN_PASSWORD},
            )
            assert login.status_code == 200
            with sqlite3.connect(db_path) as connection:
                connection.execute(
                    "UPDATE users SET active = 0 WHERE username = ?",
                    (TEST_ADMIN_USERNAME,),
                )
            assert client.get("/api/v1/auth/whoami").status_code == 401
            denied = client.post(
                "/api/v1/auth/login",
                json={"username": TEST_ADMIN_USERNAME, "password": TEST_ADMIN_PASSWORD},
            )
            assert denied.status_code == 401

            with sqlite3.connect(db_path) as connection:
                connection.execute(
                    "UPDATE users SET active = 1, role = 'viewer' WHERE username = ?",
                    (TEST_ADMIN_USERNAME,),
                )
            denied = client.post(
                "/api/v1/auth/login",
                json={"username": TEST_ADMIN_USERNAME, "password": TEST_ADMIN_PASSWORD},
            )
            assert denied.status_code == 401
    finally:
        app.state.engine.dispose()


def test_admin_password_sync_revokes_existing_sessions(tmp_path):
    settings = admin_settings(tmp_path)
    app = create_app(settings)
    db_path = Path(settings.database_url.removeprefix("sqlite:///"))
    try:
        with TestClient(app) as client:
            login = client.post(
                "/api/v1/auth/login",
                json={"username": TEST_ADMIN_USERNAME, "password": TEST_ADMIN_PASSWORD},
            )
            assert login.status_code == 200
            old_cookie = client.cookies.get(SESSION_COOKIE_NAME)
            assert old_cookie
    finally:
        app.state.engine.dispose()

    new_password = "a-new-admin-password"
    new_hash = hash_password(new_password, salt=b"fedcba9876543210")
    app2 = create_app(
        admin_settings(tmp_path, admin_password_hash=new_hash)
    )
    try:
        with TestClient(app2) as client:
            client.cookies.set(SESSION_COOKIE_NAME, old_cookie)
            assert client.get("/api/v1/auth/whoami").status_code == 401
            old_login = client.post(
                "/api/v1/auth/login",
                json={"username": TEST_ADMIN_USERNAME, "password": TEST_ADMIN_PASSWORD},
            )
            assert old_login.status_code == 401
            new_login = client.post(
                "/api/v1/auth/login",
                json={"username": TEST_ADMIN_USERNAME, "password": new_password},
            )
            assert new_login.status_code == 200
            with sqlite3.connect(db_path) as connection:
                revoked = connection.execute(
                    "SELECT COUNT(*) FROM user_sessions WHERE revoked_at IS NOT NULL"
                ).fetchone()[0]
            assert revoked >= 1
    finally:
        app2.state.engine.dispose()


def test_admin_login_not_configured_returns_503(tmp_path):
    settings = make_settings(tmp_path)
    app = create_app(settings)
    try:
        with TestClient(app) as client:
            response = client.post(
                "/api/v1/auth/login",
                json={"username": TEST_ADMIN_USERNAME, "password": TEST_ADMIN_PASSWORD},
            )
            assert response.status_code == 503
            assert response.json()["code"] == "AUTH_NOT_CONFIGURED"
    finally:
        app.state.engine.dispose()


def test_admin_login_does_not_shadow_service_token_or_webhook_auth(tmp_path):
    settings = admin_settings(tmp_path)
    app = create_app(settings)
    try:
        with TestClient(app) as client:
            assert client.get("/health").status_code == 200
            assert client.get(
                "/api/v1/auth/whoami",
                headers={"Authorization": f"Bearer {TEST_API_TOKEN}"},
            ).json()["auth_method"] == "service_token"
            assert client.get(
                "/api/v1/incidents",
                headers={"Authorization": "Bearer wrong-token"},
            ).status_code == 401
    finally:
        app.state.engine.dispose()
