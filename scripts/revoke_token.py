"""Operator tool: revoke gateway JWTs before they expire.

Reads the same settings (.env / environment) as the gateway, so it talks to
the same Redis. Run from the project root:

    python -m scripts.revoke_token --subject alice      # every token alice has now
    python -m scripts.revoke_token --unrevoke alice     # lift a subject revocation
    python -m scripts.revoke_token --token <jwt>        # one specific token

For --token the signature, issuer and audience are still verified (so only
real gateway tokens are accepted), but expiry is not: revoking an already
expired token is a harmless no-op.
"""
from __future__ import annotations

import argparse
import asyncio
import getpass
import sys

import jwt

from app.core.config import get_settings
from app.core.redis_client import close_redis
from app.core.revocation import revoke_subject, revoke_token_id, unrevoke_subject
from app.observability.logging import configure_logging, log_security_event


def _operator() -> str:
    try:
        return getpass.getuser()
    except (OSError, KeyError):  # no login name available (some containers)
        return "unknown"


async def _run(args: argparse.Namespace) -> int:
    # Same JSON security-event stream as the gateway, so revocations made
    # from the command line land in the SIEM too (with who ran them).
    configure_logging()
    actor = {"actor": "operator_cli", "operator": _operator()}
    try:
        if args.subject:
            cutoff = await revoke_subject(args.subject)
            log_security_event("token_revoked", principal=args.subject, scope="all_tokens", cutoff=cutoff, **actor)
            print(f"Revoked every token for subject '{args.subject}' issued at or before {cutoff}.")
        elif args.unrevoke:
            await unrevoke_subject(args.unrevoke)
            log_security_event("token_revocation_lifted", principal=args.unrevoke, scope="all_tokens", **actor)
            print(f"Removed the subject revocation for '{args.unrevoke}'.")
        else:
            settings = get_settings()
            try:
                claims = jwt.decode(
                    args.token,
                    settings.jwt_secret,
                    algorithms=[settings.jwt_algorithm],
                    issuer=settings.jwt_issuer,
                    audience=settings.jwt_audience,
                    options={"verify_exp": False, "require": ["jti", "exp", "sub"]},
                )
            except jwt.InvalidTokenError as exc:
                print(f"Not a valid gateway token: {exc}", file=sys.stderr)
                return 1
            await revoke_token_id(claims["jti"], claims["exp"])
            log_security_event(
                "token_revoked", principal=claims["sub"], scope="single_token", token_id=claims["jti"], **actor
            )
            print(f"Revoked token {claims['jti']} (subject '{claims['sub']}').")
        return 0
    finally:
        await close_redis()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--subject", help="revoke every current token of this subject")
    group.add_argument("--unrevoke", metavar="SUBJECT", help="lift a previous --subject revocation")
    group.add_argument("--token", help="revoke one specific JWT")
    return asyncio.run(_run(parser.parse_args()))


if __name__ == "__main__":
    raise SystemExit(main())
