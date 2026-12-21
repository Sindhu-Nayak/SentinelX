"""Password hashing (salted scrypt), PyJWT authentication, and FastAPI RBAC guards."""
from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional

import jwt
from fastapi import Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.config import JWT_ALGORITHM, JWT_EXPIRE_MINUTES, JWT_SECRET
from backend.app.database import get_db

try:
    from argon2 import PasswordHasher

    _argon = PasswordHasher()
except ImportError:  # documented fallback
    _argon = None

ROLE_LEVEL = {"Viewer": 0, "SOC Analyst": 1, "Administrator": 2}
ROLE_DESCRIPTIONS = {
    "Viewer": "Read-only executive visibility into SOC dashboards, logs, incidents, ML metrics, and audit verification.",
    "SOC Analyst": "Can ingest telemetry, triage incidents, add notes, run red-team simulations, and request SOAR actions.",
    "Administrator": "Full governance including SOAR approve/rollback, ML retraining, tamper-detection tests, and RBAC review.",
}


def allows(actual: str, required: str) -> bool:
    return ROLE_LEVEL.get(actual, -1) >= ROLE_LEVEL.get(required, 999)


def hash_password(password: str) -> str:
    """Hash passwords using stdlib salted hashlib.scrypt."""
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1)
    return "scrypt$" + salt.hex() + "$" + digest.hex()


def verify_password(password: str, encoded: str) -> bool:
    """Verify scrypt (constant-time hmac.compare_digest) or legacy argon2 hashes."""
    if not encoded:
        return False
    if encoded.startswith("scrypt$"):
        parts = encoded.split("$", 2)
        if len(parts) != 3:
            return False
        _, salt_hex, digest_hex = parts
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=bytes.fromhex(salt_hex),
            n=2**14,
            r=8,
            p=1,
        )
        return hmac.compare_digest(actual.hex(), digest_hex)
    if _argon:
        try:
            return _argon.verify(encoded, password)
        except Exception:
            return False
    return False


@dataclass
class AuthenticatedUser:
    id: int
    email: str
    full_name: str
    role: str


def create_access_token(
    *,
    user_id: int,
    email: str,
    full_name: str,
    role: str,
    expires_minutes: int = JWT_EXPIRE_MINUTES,
) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user_id),
        "email": email,
        "full_name": full_name,
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=expires_minutes)).timestamp()),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def decode_access_token(token: str) -> dict:
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token has expired",
        ) from exc
    except jwt.InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token",
        ) from exc


def extract_user_role(user) -> str:
    if not user.user_roles:
        return "Viewer"
    roles = sorted(
        (ur.role for ur in user.user_roles if ur.role is not None),
        key=lambda r: r.level,
        reverse=True,
    )
    return roles[0].name if roles else "Viewer"


def authenticate_token_value(token: Optional[str], db: Session) -> AuthenticatedUser:
    from backend.app.models import User

    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    claims = decode_access_token(token)
    sub = claims.get("sub")
    if not sub or not str(sub).isdigit():
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Malformed token subject")
    user = db.execute(select(User).where(User.id == int(sub))).scalar_one_or_none()
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User account unavailable")
    role_name = extract_user_role(user)
    return AuthenticatedUser(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        role=role_name,
    )


def get_current_user(
    request: Request,
    token: Optional[str] = Query(default=None, alias="token"),
    db: Session = Depends(get_db),
) -> AuthenticatedUser:
    auth_header = request.headers.get("Authorization", "")
    bearer: Optional[str] = None
    if auth_header.lower().startswith("bearer "):
        bearer = auth_header[7:].strip()
    elif token:
        bearer = token.strip()
    return authenticate_token_value(bearer, db)


def require_role(required: str):
    def dependency(user: AuthenticatedUser = Depends(get_current_user)) -> AuthenticatedUser:
        if not allows(user.role, required):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Forbidden: requires '{required}' role (current role: '{user.role}')",
            )
        return user

    return dependency
