"""Secure routing to Anthropic & OpenAI (Layer 3), with Layer 2 input
guardrails applied before forwarding and Layer 4 output inspection applied
to whatever comes back, before it ever reaches the caller.
"""
from __future__ import annotations

import logging

from fastapi import APIRouter, Body, Depends, HTTPException, Request
from starlette.concurrency import run_in_threadpool

from app.core.config import get_settings
from app.core.message_payload import sanitize_request
from app.core.request_policy import enforce_anthropic_policy, enforce_openai_policy
from app.core.secrets import get_anthropic_api_key, get_openai_api_key
from app.core.security import Principal, get_current_principal
from app.core.upstream import forward_with_retry
from app.guardrails import prompt_leak
from app.guardrails.output_inspection import inspect_output, sanitize_output
from app.observability.logging import log_security_event
from app.observability.metrics import THREATS_BLOCKED_TOTAL

logger = logging.getLogger("gateway.proxy")

router = APIRouter(prefix="/v1", tags=["proxy"])


_ANTHROPIC_BODY_EXAMPLE = {
    "model": "claude-sonnet-5-5",
    "max_tokens": 100,
    "messages": [{"role": "user", "content": "Hello, Claude!"}],
}


@router.post("/anthropic/messages")
async def proxy_anthropic_messages(
    request: Request,
    body: dict = Body(..., openapi_examples={"basic": {"summary": "Basic message", "value": _ANTHROPIC_BODY_EXAMPLE}}),
    principal: Principal = Depends(get_current_principal),
):
    settings = get_settings()

    # Guardrails are CPU-bound regex work: run them in a worker thread so one
    # heavy request can't stall the event loop (and every other caller).
    sanitized_body = await run_in_threadpool(_apply_input_guardrails, enforce_anthropic_policy(body), principal)
    system_prompt, canary = _prepare_leak_checks(sanitized_body)

    client = request.app.state.http_client
    response = await forward_with_retry(
        client,
        method="POST",
        url=f"{settings.anthropic_base_url}/v1/messages",
        headers={
            "x-api-key": get_anthropic_api_key(),
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        },
        json_body=sanitized_body,
        timeout=settings.upstream_timeout_seconds,
        max_retries=settings.upstream_max_retries,
    )

    return await run_in_threadpool(_inspect_and_return, response, principal, system_prompt, canary)


_OPENAI_BODY_EXAMPLE = {
    "model": "gpt-4o-mini",
    "messages": [{"role": "user", "content": "Hello!"}],
}


@router.post("/openai/chat/completions")
async def proxy_openai_chat_completions(
    request: Request,
    body: dict = Body(..., openapi_examples={"basic": {"summary": "Basic message", "value": _OPENAI_BODY_EXAMPLE}}),
    principal: Principal = Depends(get_current_principal),
):
    settings = get_settings()

    sanitized_body = await run_in_threadpool(_apply_input_guardrails, enforce_openai_policy(body), principal)
    system_prompt, canary = _prepare_leak_checks(sanitized_body)

    client = request.app.state.http_client
    response = await forward_with_retry(
        client,
        method="POST",
        url=f"{settings.openai_base_url}/v1/chat/completions",
        headers={
            "Authorization": f"Bearer {get_openai_api_key()}",
            "content-type": "application/json",
        },
        json_body=sanitized_body,
        timeout=settings.upstream_timeout_seconds,
        max_retries=settings.upstream_max_retries,
    )

    return await run_in_threadpool(_inspect_and_return, response, principal, system_prompt, canary)


def _apply_input_guardrails(body: dict, principal: Principal) -> dict:
    sanitized_body, reports = sanitize_request(body)
    pii_kinds = sorted({kind for report in reports for kind in report.pii_kinds})
    if pii_kinds:
        logger.info("pii_redacted principal=%s kinds=%s", principal.subject, pii_kinds)
    return sanitized_body


def _relay_upstream_error(status_code: int, payload, principal: Principal):
    """Turn a provider 4xx into a response that doesn't reveal the gateway's
    own credential state or the provider's raw error document."""
    if status_code in (401, 403):
        # The provider rejected the GATEWAY's key: an operator problem, not
        # the caller's, and nothing the caller should learn details about.
        log_security_event("upstream_auth_failed", principal=principal.subject, upstream_status=status_code)
        raise HTTPException(status_code=502, detail="Upstream provider rejected the gateway's request.")
    if status_code == 429:
        raise HTTPException(status_code=429, detail="Upstream provider is rate limiting; retry later.")

    message = None
    if isinstance(payload, dict):
        error = payload.get("error")
        if isinstance(error, dict) and isinstance(error.get("message"), str):
            message = error["message"]
    raise HTTPException(
        status_code=status_code,
        detail={"error": "upstream_rejected_request", "message": message or "The provider rejected the request."},
    )


def _prepare_leak_checks(sanitized_body: dict) -> tuple[str, str | None]:
    """The system prompt the model will see (for the verbatim-leak check),
    and the canary added to it when SYSTEM_PROMPT_CANARY is on."""
    system_prompt = prompt_leak.system_prompt_text(sanitized_body)
    canary = prompt_leak.add_canary(sanitized_body) if get_settings().system_prompt_canary else None
    return system_prompt, canary


def _inspect_and_return(response, principal: Principal, system_prompt: str = "", canary: str | None = None):
    if response.status_code >= 500:
        raise HTTPException(status_code=502, detail="Upstream provider error.")

    try:
        payload = response.json()
    except ValueError:
        # Non-JSON upstream response (shouldn't normally happen) — pass the
        # status through without attempting output inspection on it.
        raise HTTPException(status_code=502, detail="Upstream returned a non-JSON response.") from None

    if response.status_code >= 400:
        # Don't run output guardrails on the provider's own error payloads.
        _relay_upstream_error(response.status_code, payload, principal)

    finding = inspect_output(payload, system_prompt=system_prompt, canary=canary)
    if finding.blocked:
        _block_output(principal, finding.reasons)
    if finding.reasons:
        # Flagged but allowed (insecure code with BLOCK_INSECURE_CODE_OUTPUT
        # off, a verbatim prompt match with SYSTEM_PROMPT_LEAK_ACTION=log).
        log_security_event("output_flagged", principal=principal.subject, reasons=finding.reasons)

    # Not blocked: rewrite the text the client will show (external images,
    # links carrying data, disallowed HTML, personal data). Tool-call inputs
    # are left alone.
    summary = sanitize_output(payload)
    if summary.unsafe:
        # The rewrite couldn't make the text render safely: fail closed.
        _block_output(principal, ["output_exfiltration_unresolved"])
    if summary.images_removed:
        THREATS_BLOCKED_TOTAL.labels(threat_type="output_exfiltration_image").inc(summary.images_removed)
    if summary.links_neutralized:
        THREATS_BLOCKED_TOTAL.labels(threat_type="output_exfiltration_link").inc(summary.links_neutralized)
    if summary.html_neutralized:
        THREATS_BLOCKED_TOTAL.labels(threat_type="output_disallowed_html").inc()
    if summary.changed:
        log_security_event(
            "output_sanitized",
            principal=principal.subject,
            images_removed=summary.images_removed,
            links_neutralized=summary.links_neutralized,
            html_neutralized=summary.html_neutralized,
            pii_kinds=summary.pii_kinds,
        )
    return payload


def _block_output(principal: Principal, reasons: list[str]):
    for reason in reasons:
        THREATS_BLOCKED_TOTAL.labels(threat_type=reason).inc()
    log_security_event("output_blocked", principal=principal.subject, reasons=reasons)
    # The specific reasons go to the security log only: telling the caller
    # which detector fired would help them tune a bypass.
    raise HTTPException(
        status_code=502,
        detail={
            "error": "output_blocked_by_guardrail",
            "message": "The upstream response was blocked because it appears to contain a "
            "leaked secret, the system prompt, dangerous code or content that could leak data.",
        },
    )
