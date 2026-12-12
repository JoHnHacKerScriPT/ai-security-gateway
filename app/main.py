"""AI Security Gateway — FastAPI async entrypoint.

Wires together every layer: async httpx upstream client, JWT/API-key auth,
Redis token-bucket rate limiting (Layer 1), input guardrails (Layer 2),
secure routing to Anthropic/OpenAI (Layer 3), output inspection (Layer 4),
and structured logging + Prometheus metrics (Layer 5).
"""
from __future__ import annotations

import hmac
from contextlib import asynccontextmanager

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from redis.exceptions import RedisError

from app.core.config import get_settings
from app.core.redis_client import close_redis, get_redis
from app.core.secrets import SecretNotConfigured
from app.core.security import Principal, bearer_token_from_header, get_current_principal
from app.guardrails.exceptions import GuardrailViolation
from app.middleware.body_limit import BodySizeLimitMiddleware
from app.middleware.rate_limit import RateLimitMiddleware
from app.observability.logging import configure_logging, log_security_event
from app.observability.metrics import AUTH_FAILURES_TOTAL, THREATS_BLOCKED_TOTAL, MetricsMiddleware, render_latest
from app.routers.auth import router as auth_router
from app.routers.proxy import router as proxy_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    configure_logging()
    app.state.http_client = httpx.AsyncClient(timeout=settings.upstream_timeout_seconds)
    app.state.redis = get_redis()
    yield
    await app.state.http_client.aclose()
    await close_redis()


# /metrics skips the general rate limiter (so a Prometheus scraper is never
# throttled), so FAILED token attempts get their own per-IP limit instead.
#
# The CORRECT token is always accepted, even from a locked-out IP. Behind a
# reverse proxy every client shares one IP, so a lockout that also refused
# the right token let an attacker blind monitoring (Prometheus included) with
# 10 bad requests. Accepting it costs no brute-force protection: METRICS_TOKEN
# must be 32+ characters, far beyond guessing. The lockout still answers
# wrong guesses with 429 and stops them flooding the security log.
METRICS_MAX_FAILED_ATTEMPTS = 10
METRICS_FAILURE_WINDOW_SECONDS = 300


async def _require_metrics_access(request: Request) -> None:
    settings = get_settings()
    if not settings.metrics_token:
        if settings.is_production:
            # No token configured in production: don't expose internals at all.
            raise HTTPException(status_code=404)
        return

    token = bearer_token_from_header(request.headers.get("authorization")) or ""
    if hmac.compare_digest(token.encode(), settings.metrics_token.encode()):
        return

    client_ip = request.client.host if request.client else "unknown"
    failures_key = f"metrics_auth_failures:{client_ip}"
    redis = get_redis()
    failures = await redis.incr(failures_key)
    if failures == 1:
        await redis.expire(failures_key, METRICS_FAILURE_WINDOW_SECONDS)
    AUTH_FAILURES_TOTAL.labels(reason="bad_metrics_token").inc()

    if failures > METRICS_MAX_FAILED_ATTEMPTS:
        # Locked out: still counted (metric above), no longer logged one by one.
        raise HTTPException(
            status_code=429,
            detail="Too many failed metrics authentication attempts.",
            headers={"Retry-After": str(METRICS_FAILURE_WINDOW_SECONDS)},
        )
    log_security_event(
        "auth_failed",
        reason="bad_metrics_token",
        client_ip=client_ip,
        path=request.scope["path"],
        failed_attempts=failures,
    )
    raise HTTPException(status_code=401, detail="Invalid metrics token", headers={"WWW-Authenticate": "Bearer"})


def create_app() -> FastAPI:
    settings = get_settings()
    # Interactive API docs are a map of the attack surface: dev only.
    docs_enabled = not settings.is_production
    app = FastAPI(
        title="AI Security Gateway",
        description="Security reverse proxy in front of AI provider APIs.",
        version="1.1.0",
        lifespan=lifespan,
        docs_url="/docs" if docs_enabled else None,
        redoc_url="/redoc" if docs_enabled else None,
        openapi_url="/openapi.json" if docs_enabled else None,
    )

    # Middleware order matters: Starlette runs the LAST-added middleware
    # outermost. We add RateLimitMiddleware first and MetricsMiddleware
    # second so Metrics wraps everything (including 429 responses) and
    # Redis is only consulted after that outer bookkeeping. The body-size
    # cap is outermost so oversized bodies are refused before anything else.
    app.add_middleware(RateLimitMiddleware, redis=get_redis())
    app.add_middleware(MetricsMiddleware)
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=settings.max_request_bytes)

    app.include_router(proxy_router)
    app.include_router(auth_router)

    @app.exception_handler(RedisError)
    async def redis_error_handler(request: Request, exc: RedisError):
        # Fail closed: token revocation can't be checked without Redis.
        log_security_event("redis_unavailable", path=request.url.path, error_type=type(exc).__name__)
        return JSONResponse(
            status_code=503,
            content={"error": "service_unavailable", "message": "Security backend unavailable; retry later."},
        )

    @app.exception_handler(GuardrailViolation)
    async def guardrail_violation_handler(request: Request, exc: GuardrailViolation):
        THREATS_BLOCKED_TOTAL.labels(threat_type=exc.code).inc()
        log_security_event(exc.code, message=exc.message, path=request.url.path, **exc.details)
        # exc.details (detector scores, matched patterns) goes to the security
        # log only; returning it would show an attacker exactly what to evade.
        return JSONResponse(status_code=400, content={"error": exc.code, "message": exc.message})

    @app.exception_handler(httpx.TransportError)
    async def upstream_transport_error_handler(request: Request, exc: httpx.TransportError):
        log_security_event("upstream_unreachable", path=request.url.path, error_type=type(exc).__name__)
        return JSONResponse(
            status_code=504,
            content={"error": "upstream_unavailable", "message": "The upstream provider could not be reached."},
        )

    @app.exception_handler(SecretNotConfigured)
    async def secret_not_configured_handler(request: Request, exc: SecretNotConfigured):
        return JSONResponse(
            status_code=503,
            content={"error": "secret_not_configured", "message": str(exc)},
        )

    @app.get("/health", response_class=PlainTextResponse)
    async def health() -> str:
        return "ok"

    @app.get("/metrics", dependencies=[Depends(_require_metrics_access)])
    async def metrics():
        return render_latest()

    @app.get("/v1/whoami")
    async def whoami(principal: Principal = Depends(get_current_principal)):
        """Demo protected endpoint proving auth + rate limiting work end to
        end, independent of any specific upstream provider."""
        return {"subject": principal.subject, "auth_method": principal.auth_method}

    return app


app = create_app()
