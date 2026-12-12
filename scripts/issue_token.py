"""Operator tool: issue a gateway JWT for a client.

The gateway deliberately has no public "log in and get a token" endpoint:
tokens are minted by an operator with access to the gateway's settings
(JWT_SECRET), and handed to the client out-of-band. Run from the project root:

    python -m scripts.issue_token --subject alice               # default lifetime (JWT_EXPIRE_MINUTES)
    python -m scripts.issue_token --subject alice --minutes 30

The token is the only thing printed on stdout, so it can be captured:

    TOKEN=$(python -m scripts.issue_token --subject alice)

Every issued token is audit-logged (subject, token id, expiry, operator) to
stderr in the same JSON format as the gateway's security events. Revoke it
with `python -m scripts.revoke_token`.
"""
from __future__ import annotations

import argparse
import getpass
import logging
import sys

import jwt

from app.core.config import get_settings
from app.core.security import create_access_token
from app.observability.logging import configure_logging, log_security_event

MAX_MINUTES = 7 * 24 * 60  # a week: long-lived bearer tokens are a liability


def _operator() -> str:
    try:
        return getpass.getuser()
    except (OSError, KeyError):  # no login name available (some containers)
        return "unknown"


def _subject(value: str) -> str:
    value = value.strip()
    if not value or len(value) > 64 or any(ch.isspace() or not ch.isprintable() for ch in value):
        raise argparse.ArgumentTypeError("subject must be 1-64 printable characters without spaces")
    return value


def _minutes(value: str) -> int:
    minutes = int(value)
    if not 1 <= minutes <= MAX_MINUTES:
        raise argparse.ArgumentTypeError(f"minutes must be between 1 and {MAX_MINUTES}")
    return minutes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--subject", required=True, type=_subject, help="who the token is for (e.g. a client id)")
    parser.add_argument("--minutes", type=_minutes, help="lifetime in minutes (default: JWT_EXPIRE_MINUTES)")
    args = parser.parse_args(argv)

    configure_logging()
    # Audit log to stderr, so stdout carries nothing but the token.
    for handler in logging.getLogger().handlers:
        if isinstance(handler, logging.StreamHandler):
            handler.setStream(sys.stderr)

    settings = get_settings()
    token = create_access_token(args.subject, expire_minutes=args.minutes)
    claims = jwt.decode(
        token, settings.jwt_secret, algorithms=[settings.jwt_algorithm],
        issuer=settings.jwt_issuer, audience=settings.jwt_audience,
    )
    log_security_event(
        "token_issued", principal=args.subject, token_id=claims["jti"], expires_at=claims["exp"],
        actor="operator_cli", operator=_operator(),
    )
    print(token)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
