"""Session endpoints for JWT callers."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status

from app.core.revocation import revoke_token_id
from app.core.security import Principal, get_current_principal
from app.observability.logging import log_security_event

router = APIRouter(prefix="/v1/auth", tags=["auth"])


@router.post("/revoke", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_current_token(principal: Principal = Depends(get_current_principal)) -> None:
    """Log out: revoke the Bearer token used to call this endpoint, so it
    stops working immediately instead of at its expiry. (To revoke all of a
    user's tokens, e.g. after a theft, use scripts/revoke_token.py.)"""
    if principal.auth_method != "jwt" or principal.token_id is None or principal.expires_at is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only JWT sessions can be revoked; remove API keys from GATEWAY_API_KEYS instead.",
        )
    await revoke_token_id(principal.token_id, principal.expires_at)
    log_security_event("token_revoked", principal=principal.subject, scope="single_token")
