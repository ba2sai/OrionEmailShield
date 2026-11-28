"""Local scrypt authentication, HMAC-SHA256 sessions, CSRF protection, and RBAC (S02/S07)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from collections import deque
from threading import Lock
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

UserRole = Literal["viewer", "analyst", "admin"]

SESSION_COOKIE_NAME = "orion_session"
_SCRYPT_N = 16_384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32

_ROLE_HIERARCHY: dict[UserRole, frozenset[UserRole]] = {
    "viewer": frozenset({"viewer"}),
    "analyst": frozenset({"viewer", "analyst"}),
    "admin": frozenset({"viewer", "analyst", "admin"}),
}


def hash_password_scrypt(password: str, *, salt_hex: str | None = None) -> str:
    """Hash a password using scrypt with random 16-byte salt (no plaintext stored)."""
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters.")
    salt = bytes.fromhex(salt_hex) if salt_hex is not None else secrets.token_bytes(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
    )
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt.hex()}${derived.hex()}"


def verify_password_scrypt(password: str, stored_hash: str) -> bool:
    """Verify password against stored scrypt hash using constant-time comparison."""
    parts = stored_hash.strip().split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    try:
        n = int(parts[1])
        r = int(parts[2])
        p = int(parts[3])
        salt = bytes.fromhex(parts[4])
        expected = bytes.fromhex(parts[5])
    except ValueError:
        return False
    if n < 1024 or r < 1 or p < 1 or not salt or not expected:
        return False
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        dklen=len(expected),
    )
    return hmac.compare_digest(derived, expected)


class AuthUser(BaseModel):
    """Configured local operator account loaded from ORION_AUTH_USERS_JSON."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    username: str = Field(min_length=2, max_length=64)
    role: UserRole
    password_hash: str = Field(min_length=20, repr=False)


def parse_auth_users(raw_json: str | None) -> dict[str, AuthUser]:
    """Parse ORION_AUTH_USERS_JSON into username -> AuthUser mapping."""
    if raw_json is None:
        return {}
    clean = raw_json.strip()
    if not clean or clean.startswith("CHANGE_ME_"):
        return {}
    parsed = json.loads(clean)
    if not isinstance(parsed, list):
        raise ValueError("ORION_AUTH_USERS_JSON must be a JSON list of user objects.")
    users: dict[str, AuthUser] = {}
    for entry in parsed:
        user = AuthUser.model_validate(entry)
        key = user.username.strip().lower()
        if key in users:
            raise ValueError(f"Duplicate username in ORION_AUTH_USERS_JSON: '{key}'.")
        users[key] = user
    return users


class SessionPayload(BaseModel):
    """Signed session payload stored in HttpOnly cookie."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    sub: str
    role: UserRole
    tenant_id: str
    csrf: str
    exp: int


class SessionManager:
    """Signs and verifies compact HMAC-SHA256 session tokens without server state."""

    def __init__(self, secret: str | None, *, ttl_seconds: int = 28_800) -> None:
        clean = (secret or "").strip()
        self._secret_bytes = clean.encode("utf-8") if len(clean) >= 32 else b""
        self._ttl_seconds = ttl_seconds

    @property
    def is_configured(self) -> bool:
        return len(self._secret_bytes) >= 32

    def issue_token(
        self,
        *,
        username: str,
        role: UserRole,
        tenant_id: str,
    ) -> tuple[str, SessionPayload]:
        """Issue signed session token and CSRF token for an authenticated user."""
        if not self.is_configured:
            raise RuntimeError("ORION_SESSION_SECRET (>= 32 chars) must be configured.")
        payload = SessionPayload(
            sub=username,
            role=role,
            tenant_id=tenant_id,
            csrf=secrets.token_urlsafe(24),
            exp=int(time.time()) + self._ttl_seconds,
        )
        raw = payload.model_dump_json().encode("utf-8")
        body_b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
        sig = hmac.new(self._secret_bytes, body_b64.encode("ascii"), hashlib.sha256).digest()
        sig_b64 = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
        return f"{body_b64}.{sig_b64}", payload

    def verify_token(self, token: str | None, *, expected_tenant_id: str) -> SessionPayload | None:
        """Validate HMAC signature, expiration, and tenant isolation."""
        if not token or not self.is_configured or "." not in token:
            return None
        body_b64, sig_b64 = token.split(".", 1)
        expected_sig = hmac.new(
            self._secret_bytes, body_b64.encode("ascii"), hashlib.sha256
        ).digest()
        expected_b64 = base64.urlsafe_b64encode(expected_sig).decode("ascii").rstrip("=")
        if not hmac.compare_digest(sig_b64, expected_b64):
            return None
        try:
            padded = body_b64 + "=" * (-len(body_b64) % 4)
            decoded = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
            payload = SessionPayload.model_validate_json(decoded)
        except Exception:
            return None
        if payload.exp <= int(time.time()):
            return None
        if payload.tenant_id != expected_tenant_id:
            return None
        return payload


def role_satisfies(actual: UserRole, required: UserRole) -> bool:
    """Check RBAC role capability cleanly."""
    return required in _ROLE_HIERARCHY[actual]


class LoginRateLimiter:
    """In-memory sliding-window brute-force guard for /v1/auth/login."""

    def __init__(self, *, max_attempts: int = 10, window_seconds: int = 300) -> None:
        self._max_attempts = max_attempts
        self._window_seconds = float(window_seconds)
        self._attempts: dict[str, deque[float]] = {}
        self._lock = Lock()

    def allow_and_record(self, key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self._window_seconds
        with self._lock:
            dq = self._attempts.setdefault(key, deque())
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= self._max_attempts:
                return False
            dq.append(now)
            return True

    def reset(self, key: str) -> None:
        with self._lock:
            self._attempts.pop(key, None)
