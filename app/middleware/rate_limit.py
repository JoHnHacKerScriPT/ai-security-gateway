"""Redis-backed token-bucket rate limiting (Denial-of-Wallet / DoS protection).

Each *verified* caller identity (API key id or JWT subject) gets its own bucket
of `capacity` tokens that refills at `refill_per_second`. Requests whose
credentials are missing or invalid all share one bucket per client IP, so
rotating made-up keys or tokens can't mint fresh buckets. One
request costs one token. The bucket state (tokens, last-refill timestamp) is
stored in a Redis hash and updated atomically via a Lua script, so this is
safe across multiple gateway replicas sharing the same Redis instance.
"""
from __future__ import annotations

import time

from fastapi import HTTPException
from redis.asyncio import Redis
from redis.exceptions import RedisError
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from app.core.config import get_settings
from app.core.security import authenticate_headers
from app.observability.logging import log_security_event
from app.observability.metrics import RATE_LIMIT_TRIGGERED_TOTAL

# KEYS[1] = bucket key
# ARGV[1] = capacity, ARGV[2] = refill_per_second, ARGV[3] = now (float), ARGV[4] = cost, ARGV[5] = ttl_seconds
_RATE_LIMIT_LUA = """
local tokens = tonumber(redis.call('HGET', KEYS[1], 'tokens'))
local ts = tonumber(redis.call('HGET', KEYS[1], 'ts'))
local capacity = tonumber(ARGV[1])
local refill_rate = tonumber(ARGV[2])
local now = tonumber(ARGV[3])
local cost = tonumber(ARGV[4])
local ttl = tonumber(ARGV[5])

if tokens == nil then
  tokens = capacity
  ts = now
end

local delta = now - ts
if delta < 0 then delta = 0 end
tokens = math.min(capacity, tokens + delta * refill_rate)

local allowed = 0
if tokens >= cost then
  tokens = tokens - cost
  allowed = 1
end

redis.call('HSET', KEYS[1], 'tokens', tokens, 'ts', now)
redis.call('EXPIRE', KEYS[1], ttl)

return {allowed, tostring(tokens)}
"""

EXEMPT_PATHS = {"/health", "/metrics"}


async def resolve_rate_limit_key(request: Request) -> str:
    """Pick the bucket for this request from the caller's VERIFIED identity.

    Uses the exact same `authenticate` logic as the auth dependency, so the
    bucket always belongs to the principal that is actually served. The key
    is the principal alone (not principal + IP), so one credential can't
    multiply its quota by spreading requests across addresses.
    """
    try:
        principal = await authenticate_headers(request.headers)
    except HTTPException:
        client_ip = request.client.host if request.client else "unknown"
        return f"anon:{client_ip}"
    return f"{principal.auth_method}:{principal.subject}"


class RedisTokenBucketLimiter:
    """Uses plain EVAL (not EVALSHA/register_script) on purpose: redis-py's
    Script wrapper caches the script server-side and calls EVALSHA, falling
    back to EVAL only if it recognizes a NOSCRIPT error — but some
    Redis-protocol-compatible servers (e.g. fakeredis's TcpFakeServer, used
    for local dev without Docker) phrase that error slightly differently,
    so redis-py never triggers the fallback and every call fails. Sending
    the full script every time sidesteps that entirely and costs nothing
    meaningful (it's ~15 lines) — works identically against real Redis."""

    def __init__(self, redis: Redis, capacity: int, refill_per_second: float, ttl_seconds: int = 3600):
        self._redis = redis
        self._capacity = capacity
        self._refill_per_second = refill_per_second
        self._ttl_seconds = ttl_seconds

    async def allow(self, key: str, cost: float = 1.0) -> tuple[bool, float]:
        now = time.time()
        allowed, remaining = await self._redis.eval(
            _RATE_LIMIT_LUA,
            1,
            f"ratelimit:{key}",
            self._capacity,
            self._refill_per_second,
            now,
            cost,
            self._ttl_seconds,
        )
        return bool(int(allowed)), float(remaining)


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Starlette middleware enforcing the token bucket on every non-exempt path."""

    def __init__(self, app, redis: Redis):
        super().__init__(app)
        settings = get_settings()
        self._limiter = RedisTokenBucketLimiter(
            redis=redis,
            capacity=settings.rate_limit_bucket_capacity,
            refill_per_second=settings.rate_limit_refill_per_second,
        )

    async def dispatch(self, request: Request, call_next):
        # scope["path"] is the path the router actually dispatches on.
        # request.url is rebuilt from the Host header too, and older Starlette
        # let a crafted Host make request.url.path read "/health" while the
        # request was routed to /v1/... (rate-limit bypass).
        if request.scope["path"] in EXEMPT_PATHS:
            return await call_next(request)

        try:
            key = await resolve_rate_limit_key(request)
            allowed, remaining = await self._limiter.allow(key)
        except RedisError as exc:
            # Fail closed: without Redis we can neither rate limit nor check
            # token revocation, so refuse instead of serving unchecked.
            log_security_event("redis_unavailable", path=request.url.path, error_type=type(exc).__name__)
            return JSONResponse(
                status_code=503,
                content={"error": "service_unavailable", "message": "Security backend unavailable; retry later."},
            )

        if not allowed:
            RATE_LIMIT_TRIGGERED_TOTAL.inc()
            log_security_event("rate_limit_triggered", identity_key=key, path=request.url.path)
            return JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded. Slow down."},
                headers={"Retry-After": "1"},
            )

        response = await call_next(request)
        response.headers["X-RateLimit-Remaining"] = f"{remaining:.2f}"
        return response
