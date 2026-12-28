"""Create a throwaway .env for a live test of the gateway.

Run it from the root of a fresh clone of the repo (never your working copy):

    python eval/live/make_env.py

It copies .env.example, fills every secret with a new random value, puts in
FAKE provider keys, and sets the settings production mode needs. Nothing is
printed: the test script reads the API key from the file itself.
"""

from __future__ import annotations

import secrets
import sys
from pathlib import Path

OVERRIDES = {
    "APP_ENV": "production",
    "JWT_SECRET": secrets.token_urlsafe(48),
    "GATEWAY_API_KEYS": f"livetest:{secrets.token_urlsafe(32)}",
    "METRICS_TOKEN": secrets.token_urlsafe(32),
    "REDIS_PASSWORD": secrets.token_urlsafe(32),
    # Fake keys on purpose: blocked requests never reach the provider, and
    # allowed ones prove they got through when the provider rejects the key.
    "ANTHROPIC_API_KEY": "sk-ant-livetest-fake-key-not-real",
    "OPENAI_API_KEY": "sk-livetest-fake-key-not-real",
    "ALLOWED_ANTHROPIC_MODELS": "claude-sonnet-5-5",
    "ALLOWED_OPENAI_MODELS": "gpt-4o-mini",
    "UPSTREAM_MAX_RETRIES": "0",
}


def main() -> int:
    example = Path(".env.example")
    target = Path(".env")
    if not example.exists():
        print("Run this from the root of a clone of ai-security-gateway (.env.example not found).")
        return 1
    if target.exists():
        print(".env already exists here. This must be a fresh clone: refusing to overwrite it.")
        return 1

    seen = set()
    lines = []
    for line in example.read_text(encoding="utf-8").splitlines():
        key = line.split("=", 1)[0].strip()
        if "=" in line and not line.lstrip().startswith("#") and key in OVERRIDES:
            lines.append(f"{key}={OVERRIDES[key]}")
            seen.add(key)
        else:
            lines.append(line)
    for key in OVERRIDES.keys() - seen:
        lines.append(f"{key}={OVERRIDES[key]}")

    target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("Wrote .env with fresh random secrets and fake provider keys.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
