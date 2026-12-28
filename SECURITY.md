# Security Policy

AI Security Gateway is a security tool, so vulnerabilities in it are taken
seriously. Thank you for helping keep it safe.

## Supported versions

| Version | Supported |
|---|---|
| Latest `main` (Python 3.12, 3.13, 3.14) | ✅ |
| Older commits | ❌ |

Fixes are made on `main` only. Please check that an issue still exists on the
latest `main` before reporting it.

## Reporting a vulnerability

**Please do not open a public issue, pull request or discussion for a
security problem.** Public reports put everyone running the gateway at risk
before a fix exists.

Report it privately instead, through GitHub:

1. Go to the repository's **Security** tab.
2. Click **Report a vulnerability**
   ([direct link](https://github.com/JoHnHacKerScriPT/ai-security-gateway/security/advisories/new)).
3. Fill in the form. Only the maintainer can see it.

A useful report includes:

- the affected endpoint, component or file;
- the steps or request needed to reproduce it (a `curl` command is ideal);
- what an attacker gains (for example: bypassing authentication, getting a
  prompt injection past the guardrails, leaking a secret);
- the commit you tested against.

Never include real API keys, tokens or personal data in a report. Use fake
values.

## What to expect

This is a personal project maintained on a best-effort basis:

- You will get an acknowledgement once the report has been read.
- Confirmed issues are fixed on `main` with a regression test, and the
  advisory is published once the fix is available.
- Reporters are credited in the advisory unless they prefer to stay anonymous.

Please give the fix a reasonable amount of time before disclosing the issue
publicly.

## Scope

**In scope**: problems in this repository's code and configuration, such as:

- authentication or authorization bypass (JWT, API keys, token revocation);
- getting around a guardrail in a way the README doesn't already list as a
  known limitation (prompt-injection detection, PII and secret redaction,
  output inspection, the request policy);
- secrets or provider API keys leaking to clients, logs or metrics;
- rate-limit bypass or denial of service (crashes, unbounded memory or CPU use);
- weaknesses in the Docker, Compose or CI setup, or the dependency pinning.

**Out of scope**:

- the known limitations listed in the [README](README.md#known-limitations)
  (for example: pattern-based detection missing a new wording in general, or
  images not being scanned when image inputs are enabled), unless you find a
  concrete bypass of a protection the gateway claims to provide;
- vulnerabilities in Anthropic's or OpenAI's own services;
- vulnerabilities in third-party dependencies that are already public. These
  are tracked by `pip-audit` in CI; a report is still welcome if the gateway
  is exploitable through one;
- problems that need an already-compromised host, a leaked `.env` file, or
  settings the documentation marks as development-only (`APP_ENV=development`,
  `USE_FAKE_REDIS=true`).

## Security practices in this project

- Every pull request and push to `main` runs linting (ruff), static analysis
  (Bandit), a dependency vulnerability audit (pip-audit), a hash check of the
  production lock file and the full test suite on Python 3.12, 3.13 and 3.14.
- Production dependencies are pinned to exact versions **and** sha256 hashes;
  Docker images are pinned by digest and GitHub Actions by commit SHA.
- Every security fix comes with a test that reproduces the original problem.
- The prompt-injection detector is measured against a fixed set of attacks
  and harmless look-alikes on every change; CI fails if it gets worse
  (see [eval/RESULTS.md](eval/RESULTS.md)).
- The app refuses to start with weak or placeholder secrets, and secrets are
  never committed (`.env` and its variants are ignored by Git).

See the [Security features](README.md#security-features) section of the README
for how the gateway maps to the OWASP Top 10 and the OWASP Top 10 for LLM
Applications.
