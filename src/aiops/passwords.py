"""Password hashing helpers for the administrator dashboard login."""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import secrets
import sys

SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 64
SCRYPT_MAXMEM = 64 * 1024 * 1024
SALT_BYTES = 16
MAX_PASSWORD_LENGTH = 1024
MIN_PASSWORD_LENGTH = 12


class PasswordHashError(ValueError):
    """Raised when an encoded password hash or password input is invalid."""


def _b64encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _b64decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


def _derive(password: str, salt: bytes, *, n: int, r: int, p: int, dklen: int) -> bytes:
    if not isinstance(password, str):
        raise PasswordHashError("password must be a string")
    if not password or len(password) > MAX_PASSWORD_LENGTH:
        raise PasswordHashError("password length is out of range")
    try:
        return hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            dklen=dklen,
            maxmem=SCRYPT_MAXMEM,
        )
    except (ValueError, TypeError) as exc:
        raise PasswordHashError("password hashing parameters are invalid") from exc


def validate_password_hash(encoded: str) -> None:
    if not isinstance(encoded, str) or len(encoded) > 512:
        raise PasswordHashError("password hash is invalid")
    parts = encoded.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        raise PasswordHashError("password hash must use scrypt$n$r$p$salt$hash")
    try:
        n, r, p = (int(parts[index]) for index in (1, 2, 3))
    except ValueError as exc:
        raise PasswordHashError("password hash parameters are invalid") from exc
    if (n, r, p) != (SCRYPT_N, SCRYPT_R, SCRYPT_P):
        raise PasswordHashError("password hash parameters are not supported")
    try:
        salt = _b64decode(parts[4])
        digest = _b64decode(parts[5])
    except (ValueError, TypeError) as exc:
        raise PasswordHashError("password hash encoding is invalid") from exc
    if len(salt) != SALT_BYTES or len(digest) != SCRYPT_DKLEN:
        raise PasswordHashError("password hash lengths are invalid")


def hash_password(password: str, *, salt: bytes | None = None) -> str:
    raw_salt = salt if salt is not None else secrets.token_bytes(SALT_BYTES)
    if len(raw_salt) != SALT_BYTES:
        raise PasswordHashError("salt must be 16 bytes")
    digest = _derive(
        password,
        raw_salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
    )
    return (
        f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}$"
        f"{_b64encode(raw_salt)}${_b64encode(digest)}"
    )


def verify_password(password: str, encoded: str | None) -> bool:
    if not encoded or len(password) > MAX_PASSWORD_LENGTH:
        return False
    try:
        validate_password_hash(encoded)
    except PasswordHashError:
        return False
    parts = encoded.split("$")
    salt = _b64decode(parts[4])
    expected = _b64decode(parts[5])
    try:
        actual = _derive(
            password,
            salt,
            n=SCRYPT_N,
            r=SCRYPT_R,
            p=SCRYPT_P,
            dklen=SCRYPT_DKLEN,
        )
    except PasswordHashError:
        return False
    return hmac.compare_digest(actual, expected)


def _read_password() -> str:
    if sys.stdin.isatty():
        first = getpass.getpass("Admin password: ")
        second = getpass.getpass("Confirm password: ")
        if first != second:
            raise PasswordHashError("passwords do not match")
        return first
    return sys.stdin.readline().rstrip("\r\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate an AIOPS_ADMIN_PASSWORD_HASH for the dashboard."
    )
    parser.add_argument("command", choices=("hash",), help="hash: print an encoded hash")
    args = parser.parse_args(argv)
    if args.command == "hash":
        try:
            password = _read_password()
            if len(password) < MIN_PASSWORD_LENGTH:
                raise PasswordHashError(
                    f"password must contain at least {MIN_PASSWORD_LENGTH} characters"
                )
            print(hash_password(password))
        except PasswordHashError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
