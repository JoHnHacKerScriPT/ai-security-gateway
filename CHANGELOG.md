# Changelog

Every release is measured before and after the change, by running attacks
against the real code. Tags: [releases](https://github.com/JoHnHacKerScriPT/ai-security-gateway/tags).

## v1.2 — 2026-12-28 · Indirect prompt injection

The detector now covers instructions planted in tool descriptions, tool
results and documents, and it has an evaluation harness that measures it.
Details: [eval/RESULTS.md](eval/RESULTS.md) ·
[pull request #11](https://github.com/JoHnHacKerScriPT/ai-security-gateway/pull/11).

| | v1.1 | v1.2 |
|---|---|---|
| Attacks blocked (evaluation set) | 3 / 44 | 30 / 44 |
| Harmless texts wrongly blocked | 2 / 61 | 0 / 61 |
| Lab payloads blocked (PortSwigger, DVMCP) | 0 / 6 | 6 / 6 |
| Held-out attacks blocked | 0 / 10 | 1 / 10 |
| Detection rules | 13 | 39 |
| Automated tests | 411 | 466 |

**Added**
- Evaluation harness (`eval/`): 44 attack cases from PortSwigger and DVMCP
  lab payloads and variations, 61 harmless look-alikes, a runner with
  per-category and per-difficulty reports, committed before/after reports.
- 26 detector rules: secret exfiltration requests, fake turn markers,
  end-of-data markers followed by an order, data-escape sequences, pseudo-tags,
  comments and headings addressed to the model, concealment and tool
  steering, decode-and-run, spelled-out words, link exfiltration, and Greek
  versions of the main families.
- CI job that fails if the detection rate drops below 68% or any harmless
  text is blocked.
- Live test (`eval/live/`): runs the gateway with `docker compose` in
  production mode and sends it 25 real requests (lab payloads, harmless
  look-alikes, auth, policy, limits). Result: 25 / 25.
- 55 tests: attacks, harmless look-alikes, and linear-time checks on long
  hostile input.

**Fixed**
- Two false positives on ordinary system prompts (a `## System` heading; the
  system-prompt-exfiltration rule matching across sentences).

**Security**
- Two patterns written during this change took quadratic time on long
  hostile input (CPU denial of service): runs of characters like `]]]]`, and
  secret names inside inputs like `a-a-a-…`. Both were fixed before release,
  and a linear-time matcher handles the verb → secret → destination rules.

**Known limitation**
- Calm, natural-language injections still pass (1 / 14 hard cases, 1 / 10
  held out). See the conclusion in [eval/RESULTS.md](eval/RESULTS.md).

## v1.1 — 2026-12-12 · Output protections

![v1.1 measured before and after](docs/img/v1.1-before-after.png)

**Added**
- Output inspection: exfiltration through Markdown and HTML is checked with
  a CommonMark parser (external images stripped, data-carrying links
  neutralized, HTML allow-list, fail closed).
- System prompt leakage detection (15+ consecutive words, also base64 or
  letter-split) and an optional per-request canary.
- Redaction of personal data in answers, context-aware for bare numbers.
- `SECURITY.md` and private vulnerability reporting.
- CI check that `requirements.lock` matches `requirements.txt`.

**Fixed**
- Token-limit bypass (450 KB of text counted as 2 tokens).
- Regex CPU denial of service (6.3 s for one hostile request, now 0.001 s).
- Five request fields that were not inspected; hidden text.
- Detector false positives and bypasses; output scanner precision.
- Revocations now persist across restarts.

## v1.0-hardened — 2026-12-06 · First release

- Async reverse proxy for the Anthropic and OpenAI APIs: body size limit,
  per-caller rate limiting, JWT and API-key authentication with revocation,
  request policy, input guardrails (prompt injection, PII and secret
  redaction), output scanning for leaked secrets and insecure code, JSON
  security logs and Prometheus metrics.
- Hardened Docker setup, hash-pinned dependencies, CI with ruff, Bandit,
  pip-audit and tests on Python 3.12–3.14.
- 245 tests.
