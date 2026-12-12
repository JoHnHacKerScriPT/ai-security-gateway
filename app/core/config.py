"""Centralized configuration for the AI Security Gateway.

All runtime configuration is loaded from environment variables (see
.env.example). Never hardcode secrets here — this module only defines
*how* config is loaded, not the values themselves.
"""
from __future__ import annotations

from functools import lru_cache
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Values that appear in docs/.env.example. A secret equal to one of these is
# public knowledge, so anyone could forge tokens with it.
_PLACEHOLDER_SECRETS = frozenset({"change-me-to-a-long-random-value", "insecure-dev-secret-change-me"})

# RFC 7518 §3.2: an HMAC key must be at least as long as the hash output.
_MIN_SECRET_BYTES = {"HS256": 32, "HS384": 48, "HS512": 64}

# Substrings that mark a GATEWAY_API_KEYS secret as copied from docs/.env.example.
_API_KEY_PLACEHOLDER_MARKERS = ("change-me", "demo-secret", "your-real-key", "your_real_key")
_MIN_API_KEY_SECRET_LENGTH = 32

_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def _parse_api_keys(raw: str) -> dict[str, str]:
    """Parse GATEWAY_API_KEYS ('id:secret,id2:secret2') strictly.

    A malformed, duplicated, placeholder or short entry raises ValueError so
    the app refuses to start, instead of silently accepting a key anyone who
    has read .env.example could use. Error messages name the key id only,
    never the secret.
    """
    result: dict[str, str] = {}
    for pair in raw.split(","):
        pair = pair.strip()
        if not pair:
            continue
        key_id, sep, key_secret = pair.partition(":")
        key_id, key_secret = key_id.strip(), key_secret.strip()
        if not sep or not key_id or not key_secret:
            raise ValueError("GATEWAY_API_KEYS entries must look like 'key_id:key_secret'.")
        if key_id in result:
            raise ValueError(f"GATEWAY_API_KEYS has a duplicate key id '{key_id}'.")
        if any(marker in key_secret.lower() for marker in _API_KEY_PLACEHOLDER_MARKERS):
            raise ValueError(f"GATEWAY_API_KEYS secret for '{key_id}' is still a placeholder value.")
        if len(key_secret) < _MIN_API_KEY_SECRET_LENGTH:
            raise ValueError(
                f"GATEWAY_API_KEYS secret for '{key_id}' must be at least {_MIN_API_KEY_SECRET_LENGTH} characters."
            )
        result[key_id] = key_secret
    return result


def _parse_csv(raw: str) -> frozenset[str]:
    return frozenset(item.strip() for item in raw.split(",") if item.strip())


class Settings(BaseSettings):
    # hide_input_in_errors: a failed validation must not print JWT_SECRET, API
    # keys or provider keys into startup logs (pydantic's default includes
    # the raw input values in the error message).
    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8", extra="ignore", hide_input_in_errors=True
    )

    # ---- App ----
    # No default on purpose (same as JWT_SECRET): a deployment that forgets to
    # set APP_ENV must not silently get development behaviour (open /docs and
    # /metrics). The Docker image sets APP_ENV=production itself.
    app_env: Literal["development", "production"]
    log_level: str = "INFO"

    # ---- Auth ----
    # No default on purpose: if JWT_SECRET is missing the app refuses to start
    # instead of silently signing tokens with a well-known fallback value.
    jwt_secret: str
    jwt_algorithm: Literal["HS256", "HS384", "HS512"] = "HS256"
    jwt_expire_minutes: int = 60
    # Every token is minted with, and must carry, this issuer and audience, so a
    # token signed for some other service that shares the secret is rejected.
    jwt_issuer: str = "ai-security-gateway"
    jwt_audience: str = "ai-security-gateway"
    gateway_api_keys: str = ""  # "key_id:key_secret,key_id2:key_secret2"

    # ---- Ops endpoints ----
    # When set, GET /metrics requires "Authorization: Bearer <METRICS_TOKEN>".
    # When unset, /metrics is open in development and disabled in production.
    metrics_token: str = ""

    # ---- Redis / rate limiting ----
    redis_url: str = "redis://localhost:6379/0"
    # Dev-only escape hatch: use fakeredis's in-process FakeAsyncRedis instead of a
    # real Redis connection. Never set this in production - see redis_client.py.
    use_fake_redis: bool = False
    # Token bucket per caller: up to `capacity` requests at once, refilled at
    # `refill_per_second` (60 and 1.0 = bursts of 60, then 1 request/second).
    rate_limit_bucket_capacity: int = 60
    rate_limit_refill_per_second: float = 1.0

    # ---- Upstream providers ----
    anthropic_api_key: str = ""
    anthropic_base_url: str = "https://api.anthropic.com"
    openai_api_key: str = ""
    openai_base_url: str = "https://api.openai.com"
    upstream_timeout_seconds: float = 30.0
    upstream_max_retries: int = 2

    # ---- Guardrails ----
    # Total estimated input tokens across ALL caller-supplied text in one request
    # (system prompt, every message, tool descriptions), not per message.
    max_input_tokens: int = 8000
    block_insecure_code_output: bool = True

    # ---- Output protections (Layer 4) ----
    # Images in answers that load from another site are stripped (they can
    # exfiltrate data when rendered). Comma-separated domains whose images may
    # stay; subdomains included. Empty = strip every external image.
    allowed_image_domains: str = ""
    # Redact personal data (emails, phones, IBANs, cards, ...) in answer text.
    redact_output_pii: bool = True
    # Flag an answer that repeats this many consecutive words of the system
    # prompt; 0 turns the check off (e.g. when the prompt dictates a fixed
    # sentence the model must say). 15 rather than 8: RAG apps put documents
    # in the system prompt, and quoting a short passage is the point there.
    system_prompt_leak_min_words: int = Field(default=15, ge=0)
    # "block" the flagged answer, or only "log" it (for RAG apps that quote
    # their documents at length). A leaked canary always blocks.
    system_prompt_leak_action: Literal["block", "log"] = "block"
    # Add a random canary token to every system prompt and block answers that
    # contain it. Off by default because it changes the prompt sent upstream.
    system_prompt_canary: bool = False

    # ---- Cost controls (Denial-of-Wallet) ----
    max_request_bytes: int = 1_000_000
    # Upper bound for max_tokens / max_completion_tokens; also injected as the
    # OpenAI default when the caller sends neither.
    max_output_tokens: int = 4096
    # Comma-separated model allow-lists. Empty means any model is accepted,
    # which is only allowed in development: production refuses to start.
    allowed_anthropic_models: str = ""
    allowed_openai_models: str = ""
    # Images can carry instructions the text guardrails can't read, so they
    # are off unless explicitly enabled (and even then inline only, no URLs).
    allow_image_inputs: bool = False

    @model_validator(mode="after")
    def _validate_jwt_secret(self) -> Settings:
        if self.jwt_secret in _PLACEHOLDER_SECRETS:
            raise ValueError("JWT_SECRET is still a placeholder value; generate a real random secret.")
        min_bytes = _MIN_SECRET_BYTES[self.jwt_algorithm]
        if len(self.jwt_secret.encode("utf-8")) < min_bytes:
            raise ValueError(f"JWT_SECRET must be at least {min_bytes} bytes for {self.jwt_algorithm}.")
        return self

    @model_validator(mode="after")
    def _validate_api_keys(self) -> Settings:
        _parse_api_keys(self.gateway_api_keys)
        return self

    @model_validator(mode="after")
    def _validate_production_safety(self) -> Settings:
        if self.app_env == "production" and self.use_fake_redis:
            # In-process fake Redis: rate limits and token revocations would be
            # per-process and lost on restart.
            raise ValueError("USE_FAKE_REDIS must not be enabled when APP_ENV=production.")
        if self.app_env == "production":
            # An empty allow-list accepts ANY model, including the most
            # expensive ones: in production that has to be a deliberate list.
            for name in ("allowed_anthropic_models", "allowed_openai_models"):
                if not _parse_csv(getattr(self, name)):
                    raise ValueError(
                        f"{name.upper()} must list the allowed models when APP_ENV=production "
                        "(an empty list would accept any model)."
                    )
        return self

    @model_validator(mode="after")
    def _validate_metrics_token(self) -> Settings:
        if self.metrics_token and len(self.metrics_token) < _MIN_API_KEY_SECRET_LENGTH:
            raise ValueError(f"METRICS_TOKEN must be at least {_MIN_API_KEY_SECRET_LENGTH} characters.")
        return self

    @model_validator(mode="after")
    def _validate_upstream_urls(self) -> Settings:
        # The provider API keys travel in these requests' headers. Plain http
        # is only tolerated for a local mock in development.
        for name in ("anthropic_base_url", "openai_base_url"):
            parsed = urlsplit(getattr(self, name))
            local_dev = self.app_env == "development" and parsed.hostname in _LOCAL_HOSTS
            if parsed.scheme != "https" and not (parsed.scheme == "http" and local_dev):
                raise ValueError(f"{name.upper()} must be an https:// URL.")
            if not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
                raise ValueError(f"{name.upper()} must be a plain https://host[:port][/path] URL.")
        return self

    @property
    def is_production(self) -> bool:
        return self.app_env == "production"

    @property
    def api_keys_map(self) -> dict[str, str]:
        """GATEWAY_API_KEYS as {key_id: key_secret} (validated at startup)."""
        return _parse_api_keys(self.gateway_api_keys)

    @property
    def anthropic_model_allowlist(self) -> frozenset[str]:
        return _parse_csv(self.allowed_anthropic_models)

    @property
    def openai_model_allowlist(self) -> frozenset[str]:
        return _parse_csv(self.allowed_openai_models)

    @property
    def allowed_image_domain_list(self) -> frozenset[str]:
        return frozenset(domain.lower().lstrip(".") for domain in _parse_csv(self.allowed_image_domains))


@lru_cache
def get_settings() -> Settings:
    return Settings()
