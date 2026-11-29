# AI Security Gateway

Async security reverse proxy in front of AI provider APIs (Anthropic, OpenAI)
that enforces authentication, rate limiting, prompt-injection defense, PII/DLP
redaction, secret-leak scanning, and security observability.

## Architecture

```
Client
  │
  ▼
[1] AppSec Core        FastAPI async engine, JWT/API-key auth, Redis token-bucket rate limiting
  │
  ▼
[2] Input Guardrails    Prompt-injection/jailbreak inspector, PII/DLP redaction, token-bound validation
  │
  ▼
[3] Secure Routing      Secrets isolation, TLS reverse proxy to Anthropic/OpenAI, timeouts, retries
  │
  ▼
[4] Output Inspection   Secret/credential leak scanner, insecure-code guard
  │
  ▼
[5] Observability       Structured JSON security logs, Prometheus metrics
```

## Status

Being built incrementally, layer by layer. See the project task list for current progress.

## Supported Python versions

Python **3.12, 3.13 and 3.14**. CI runs the full test suite on all three, and
`requirements.lock` carries hashes for all three, so it installs on any of them.
The Docker image uses 3.12.

## Local development

```bash
cp .env.example .env        # fill in real provider keys, JWT_SECRET and GATEWAY_API_KEYS
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build
```

The gateway listens on `http://localhost:8000`. Redis runs alongside it for
rate limiting and token revocation. The dev override adds live reload, `/docs`
and open `/metrics`.

The app refuses to start with placeholder or weak secrets: `JWT_SECRET` must be
long enough for its algorithm and every `GATEWAY_API_KEYS` secret at least 32
characters (`python -c "import secrets; print(secrets.token_urlsafe(32))"`).

## Production

```bash
docker compose up --build   # APP_ENV=production, no reload, read-only container
```

In production `/docs`, `/redoc` and `/openapi.json` are disabled, and `/metrics`
returns 404 unless `METRICS_TOKEN` is set (then it needs `Authorization: Bearer
<METRICS_TOKEN>`). Set `ALLOWED_ANTHROPIC_MODELS` / `ALLOWED_OPENAI_MODELS`.

## Revoking tokens

- A client logs out with `POST /v1/auth/revoke` (its Bearer token stops working at once).
- An operator revokes every current token of a user, e.g. after a theft:
  `python -m scripts.revoke_token --subject alice` (undo with `--unrevoke alice`),
  or one specific token with `--token <jwt>`.
- API keys are revoked by removing them from `GATEWAY_API_KEYS`.

## Running tests

```bash
pip install -r requirements-dev.txt
pytest
```

## Security tooling

- `bandit -r app` — static application security testing (SAST)
- `ruff check .` — linting
- GitHub Actions workflow (`.github/workflows/security.yml`) runs both on every push/PR.
