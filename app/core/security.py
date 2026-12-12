"""Authentication & authorization for the AI Security Gateway.

Supports two credential schemes on every request:
  * `Authorization: Bearer <JWT>` — signed with JWT_SECRET (HS256 by default).
  * `X-API-Key: <key_id>:<key_secret>` — validated against GATEWAY_API_KEYS.

Either scheme resolves to a `Principal` used downstream for rate limiting,
logging, and (later) per-tenant routing decisions.

`authenticate()` is the ONE place that decides which credential wins and
whether it is valid. Both the auth dependency and the rate limiter call it,
so they can never disagree about who the caller is (they used to: the rate
limiter preferred X-API-Key while auth preferred Bearer, which let a caller
with a valid JWT dodge the limit by rotating a fake X-API-Key header).
"""
from __future__ import annotations

import hmac
import secrets
import time
from collections.abc import Mapping
from dataclasses import dataclass

import jwt
from fastapi import HTTPException, Request, Security, status
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer
from fastapi.security.utils import get_authorization_scheme_param

from app.core.config import get_settings
from app.core.revocation import is_revoked
from app.observability.logging import log_security_event
from app.observability.metrics import AUTH_FAILURES_TOTAL

# A token missing any of these is rejected, so a token minted without an
# expiry can never be valid forever, and every token has a `jti` it can be
# revoked by.
_REQUIRED_CLAIMS = ["exp", "iat", "sub", "iss", "aud", "jti"]


@dataclass(frozen=True)
class Principal:
    subject: str
    auth_method: str  # "jwt" | "api_key"
    # JWT only: lets a session revoke its own token (POST /v1/auth/revoke).
    token_id: str | None = None
    expires_at: int | None = None


# Declared purely so FastAPI/Swagger UI knows these schemes exist and renders
# the "Authorize" button + per-endpoint padlock. auto_error=False because the
# actual validation logic below still runs by hand (dual-scheme: either one is OK).
_bearer_scheme = HTTPBearer(auto_error=False, description="JWT issued by this gateway")
_api_key_scheme = APIKeyHeader(name="X-API-Key", auto_error=False, description="key_id:key_secret")


def create_access_token(subject: str, expire_minutes: int | None = None) -> str:
    """Issue a signed JWT for `subject`. There is deliberately no public token
    endpoint: operators mint tokens out-of-band with `python -m scripts.issue_token`."""
    settings = get_settings()
    ttl = expire_minutes if expire_minutes is not None else settings.jwt_expire_minutes
    now = int(time.time())
    payload = {
        "sub": subject,
        "iat": now,
        "exp": now + ttl * 60,
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "jti": secrets.token_urlsafe(16),
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


_MAX_LOGGED_IDENTITY_CHARS = 64


class AuthenticationFailed(HTTPException):
    """A 401 that also carries, for the security log only, WHY it failed and
    which identity the caller claimed. The HTTP response stays generic."""

    def __init__(self, reason: str, detail: str, *, auth_method: str | None = None, claimed: str | None = None):
        super().__init__(
            status_code=status.HTTP_401_UNAUTHORIZED, detail=detail, headers={"WWW-Authenticate": "Bearer"}
        )
        self.reason = reason
        self.auth_method = auth_method
        # Caller-supplied and unverified: truncated, and never the secret part.
        self.claimed = claimed[:_MAX_LOGGED_IDENTITY_CHARS] if claimed else None


def _claimed_subject(token: str) -> str | None:
    """Best-effort `sub` from a token that FAILED verification, for the log
    only (shows which account a stolen/forged token targets). Never trusted."""
    try:
        sub = jwt.decode(token, options={"verify_signature": False}).get("sub")
    except jwt.InvalidTokenError:
        return None
    return sub if isinstance(sub, str) else None


_JWT_FAILURE_REASONS: list[tuple[type[jwt.InvalidTokenError], str]] = [
    (jwt.ExpiredSignatureError, "expired_token"),
    (jwt.MissingRequiredClaimError, "missing_claim"),
    (jwt.InvalidAudienceError, "wrong_audience"),
    (jwt.InvalidIssuerError, "wrong_issuer"),
    (jwt.InvalidSignatureError, "bad_signature"),
    (jwt.InvalidAlgorithmError, "disallowed_algorithm"),
]


def _invalid_token(reason: str, token: str, detail: str = "Invalid or expired token") -> AuthenticationFailed:
    return AuthenticationFailed(reason, detail, auth_method="jwt", claimed=_claimed_subject(token))


async def _verify_jwt(token: str) -> Principal:
    settings = get_settings()
    try:
        # `algorithms` is a fixed allow-list from config, never taken from the
        # token header: that is what blocks "alg: none" and algorithm confusion.
        payload = jwt.decode(
            token,
            settings.jwt_secret,
            algorithms=[settings.jwt_algorithm],
            issuer=settings.jwt_issuer,
            audience=settings.jwt_audience,
            options={"require": _REQUIRED_CLAIMS},
        )
    except jwt.InvalidTokenError as exc:
        reason = next((label for kind, label in _JWT_FAILURE_REASONS if isinstance(exc, kind)), "invalid_token")
        raise _invalid_token(reason, token) from exc
    subject, jti, issued_at = payload.get("sub"), payload.get("jti"), payload.get("iat")
    if not isinstance(subject, str) or not subject:
        raise _invalid_token("missing_claim", token, "Token missing subject")
    if not isinstance(jti, str) or not jti or isinstance(issued_at, bool) or not isinstance(issued_at, int):
        raise _invalid_token("malformed_claims", token)
    # Same generic message as any other bad token: don't confirm to a token
    # thief that the token was genuine but has been revoked. The LOG says so.
    if await is_revoked(jti, subject, issued_at):
        raise _invalid_token("revoked_token", token)
    return Principal(subject=subject, auth_method="jwt", token_id=jti, expires_at=payload["exp"])


def _verify_api_key(raw_key: str) -> Principal:
    settings = get_settings()
    key_id, _, key_secret = raw_key.partition(":")
    expected = settings.api_keys_map.get(key_id)
    if expected is None:
        raise AuthenticationFailed("unknown_api_key_id", "Invalid API key", auth_method="api_key", claimed=key_id)
    # Compare bytes: compare_digest raises TypeError on non-ASCII *str*
    # input, which turned a crafted header into a 500 instead of a 401.
    if not hmac.compare_digest(expected.encode("utf-8"), key_secret.encode("utf-8")):
        raise AuthenticationFailed("wrong_api_key_secret", "Invalid API key", auth_method="api_key", claimed=key_id)
    return Principal(subject=key_id, auth_method="api_key")


def bearer_token_from_header(authorization: str | None) -> str | None:
    """Same parsing FastAPI's HTTPBearer applies to the Authorization header."""
    scheme, credentials = get_authorization_scheme_param(authorization)
    if not (authorization and scheme and credentials) or scheme.lower() != "bearer":
        return None
    return credentials


async def authenticate_headers(headers: Mapping[str, str]) -> Principal:
    """Authenticate straight from raw request headers (used by middleware)."""
    return await authenticate(bearer_token_from_header(headers.get("authorization")), headers.get("x-api-key"))


async def authenticate(bearer_token: str | None, x_api_key: str | None) -> Principal:
    """Resolve and verify the caller. Bearer wins over X-API-Key. Raises 401."""
    if bearer_token:
        return await _verify_jwt(bearer_token)

    if x_api_key:
        return _verify_api_key(x_api_key)

    raise AuthenticationFailed(
        "missing_credentials", "Missing credentials: provide 'Authorization: Bearer <jwt>' or 'X-API-Key'"
    )


async def get_current_principal(
    request: Request,
    bearer: HTTPAuthorizationCredentials | None = Security(_bearer_scheme),
    x_api_key: str | None = Security(_api_key_scheme),
) -> Principal:
    """FastAPI dependency: accepts a Bearer JWT or an X-API-Key header.
    Exactly one working credential is required; neither present -> 401.

    Every failure is logged as an `auth_failed` security event and counted
    in `gateway_auth_failures_total`, so credential guessing and replay of
    stolen or revoked tokens show up in the SIEM. This is the only place
    failures are logged: the rate limiter also authenticates each request,
    but logging there too would record every failure twice.
    """
    try:
        return await authenticate(bearer.credentials if bearer else None, x_api_key)
    except AuthenticationFailed as exc:
        AUTH_FAILURES_TOTAL.labels(reason=exc.reason).inc()
        log_security_event(
            "auth_failed",
            reason=exc.reason,
            auth_method=exc.auth_method,
            claimed_identity=exc.claimed,
            client_ip=request.client.host if request.client else None,
            path=request.scope["path"],
        )
        raise
