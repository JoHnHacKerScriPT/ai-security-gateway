"""JWT revocation, stored in the same Redis the rate limiter uses.

Two ways to kill a token before it expires:

  * revoke ONE token by its `jti` (e.g. a client logging out, or a single
    token known to be leaked). The marker lives only until the token would
    have expired anyway, so the denylist can't grow without bound.
  * revoke EVERY token of a subject issued up to now (e.g. "alice's laptop
    was stolen"). Stored as a cut-off timestamp: tokens whose `iat` is at or
    before it are rejected, tokens minted afterwards work normally. One small
    key per revoked subject; delete it with `unrevoke_subject` if needed.

Lookups fail closed: if Redis is unreachable the error propagates and the
request is refused (503), rather than accepting a possibly revoked token.
"""
from __future__ import annotations

import time

from app.core.redis_client import get_redis

_JTI_PREFIX = "revoked:jti:"
_SUBJECT_PREFIX = "revoked:sub:"


async def revoke_token_id(jti: str, expires_at: int) -> None:
    ttl = max(int(expires_at - time.time()), 1)
    await get_redis().set(f"{_JTI_PREFIX}{jti}", "1", ex=ttl)


async def revoke_subject(subject: str) -> int:
    """Revoke all of `subject`'s tokens issued up to now. Returns the cut-off."""
    cutoff = int(time.time())
    await get_redis().set(f"{_SUBJECT_PREFIX}{subject}", str(cutoff))
    return cutoff


async def unrevoke_subject(subject: str) -> None:
    await get_redis().delete(f"{_SUBJECT_PREFIX}{subject}")


async def is_revoked(jti: str, subject: str, issued_at: int) -> bool:
    jti_marker, subject_cutoff = await get_redis().mget(f"{_JTI_PREFIX}{jti}", f"{_SUBJECT_PREFIX}{subject}")
    if jti_marker is not None:
        return True
    return subject_cutoff is not None and issued_at <= int(subject_cutoff)
