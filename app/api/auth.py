"""
api/auth.py

Authentication middleware for ASHIELDER.

Two parallel auth strategies coexist:

1. Legacy / service-to-service: X-API-Key header
   - Used by existing integrations.
   - verify_api_key(request) — raises 401/429, returns key string.

2. JWT Bearer tokens: Authorization: Bearer <token>
   - Used by human users after POST /api/v1/users/login.
   - verify_jwt_token(request) — returns UserModel.
   - require_role("admin") — role-gated variant.

Dual-auth (accept either):
   verify_api_key_or_jwt(request) — returns api_key string OR UserModel.
"""

from __future__ import annotations

import time
from secrets import compare_digest
from typing import Optional

from cachetools import TTLCache

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import APIKeyHeader

from app.core.config import settings

API_KEY_NAME = "X-API-Key"
api_key_header = APIKeyHeader(name=API_KEY_NAME, auto_error=False)

# Simple in-memory rate limiter (e.g. 10 requests per minute per IP)
RATE_LIMIT = 10
RATE_LIMIT_WINDOW = 60
_rate_limits: TTLCache[str, list[float]] = TTLCache(maxsize=10_000, ttl=RATE_LIMIT_WINDOW)


def check_rate_limit(
    request: Request, *, scope: str | None = None, principal: str | None = None, limit: int = RATE_LIMIT,
) -> None:
    client = principal or (request.client.host if request.client else "unknown")
    key = f"{scope}:{client}" if scope else client
    now = time.monotonic()
    recent = [timestamp for timestamp in _rate_limits.get(key, []) if now - timestamp < RATE_LIMIT_WINDOW]
    if len(recent) >= limit:
        wait = max(1, int(RATE_LIMIT_WINDOW - (now - recent[0])) + 1)
        raise HTTPException(
            status_code=429, detail="Rate limit exceeded", headers={"Retry-After": str(wait)},
        )
    _rate_limits[key] = [*recent, now]


# ---------------------------------------------------------------------------
# Legacy: X-API-Key
# ---------------------------------------------------------------------------

async def verify_api_key(
    request: Request, api_key: str = Depends(api_key_header)
) -> str:
    """Validate X-API-Key header (legacy / service-to-service auth)."""
    if settings.DEMO_MODE:
        return "demo_mode_sih_2026"
    check_rate_limit(request)
    if not api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="API Key is missing",
        )
    if not compare_digest(api_key.encode(), settings.SECRET_KEY.encode()):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API Key",
        )
    return api_key


# ---------------------------------------------------------------------------
# JWT: Bearer token
# ---------------------------------------------------------------------------

async def verify_jwt_token(request: Request):
    """
    FastAPI dependency: require a valid Bearer JWT.
    Returns the authenticated UserModel.
    """
    from app.api.jwt_auth import get_current_user
    from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

    scheme = request.headers.get("Authorization", "")
    if not scheme.lower().startswith("bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bearer token required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    token = scheme.split(" ", 1)[1]
    from fastapi.security import HTTPAuthorizationCredentials
    creds = HTTPAuthorizationCredentials(scheme="Bearer", credentials=token)
    return await get_current_user(creds)


def require_role(*roles: str):
    """
    Dependency factory: ensure the JWT user has one of the specified roles.
    Re-exports from jwt_auth for convenience.
    """
    from app.api.jwt_auth import require_role as _require_role
    return _require_role(*roles)


# ---------------------------------------------------------------------------
# Dual-auth: accept EITHER X-API-Key OR Bearer JWT
# ---------------------------------------------------------------------------

async def verify_api_key_or_jwt(
    request: Request,
    api_key: Optional[str] = Depends(api_key_header),
):
    """
    Dual-auth dependency: accepts X-API-Key (returns key string) OR Bearer JWT
    (returns UserModel). Raises 401 if neither is present/valid.

    When DEMO_MODE=true, bypasses authentication entirely and returns a
    deterministic demo context. This MUST be disabled in production.

    Precedence: DEMO_MODE > Bearer > X-API-Key.
    """
    # 0. Demo mode bypass — SIH demonstration only
    if settings.DEMO_MODE:
        return "demo_mode_sih_2026"

    # Case pages load several independent resources. Budget authenticated reads
    # separately from provider work and unauthenticated requests.
    if request.headers.get("Authorization", "").lower().startswith("bearer "):
        try:
            user = await verify_jwt_token(request)
        except HTTPException:
            check_rate_limit(request, scope="unauthenticated")
            raise
        read_only = request.method in {"GET", "HEAD"}
        check_rate_limit(
            request, scope="read" if read_only else "write", principal=user.id, limit=120 if read_only else 20,
        )
        return user

    check_rate_limit(request)
    # 2. Fall back to X-API-Key
    if api_key and compare_digest(api_key.encode(), settings.SECRET_KEY.encode()):
        return api_key

    # 3. Neither present / valid
    if api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API Key",
        )
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required: provide X-API-Key or Authorization: Bearer <token>",
    )


async def require_case_writer(auth=Depends(verify_api_key_or_jwt)):
    """Services and analyst/admin accounts can create or modify case data."""
    if not isinstance(auth, str) and not auth.can_create():
        raise HTTPException(status_code=403, detail="This role cannot modify investigations")
    return auth
