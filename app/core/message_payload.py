"""Helpers for applying input guardrails to Anthropic/OpenAI-shaped chat
payloads without needing to know every provider's full schema.

EVERY piece of text in the request body is caller-controlled: the caller
writes the `system` prompt, and can fabricate `assistant`, `system`,
`developer` and `tool` turns just as easily as `user` turns. So guardrails
run on all of it:

  * top-level `system` (Anthropic), string or list of text blocks;
  * the `content` of every message, whatever its role;
  * text nested inside content blocks: `text` blocks, `tool_result` blocks
    (whose `content` is itself a string or a list of blocks) and plain-text
    `document` sources;
  * tool descriptions (`tools[].description`, OpenAI `tools[].function.description`)
    and the prose inside tool parameter schemas and `response_format` schemas,
    which the model reads as instructions too;
  * the arguments of earlier tool calls in the history (Anthropic `tool_use`
    input, OpenAI `tool_calls[].function.arguments`), refusal texts and
    `thinking` text;
  * OpenAI `custom` tools' descriptions and grammar definitions;
  * end-user identifiers: OpenAI `user` and `metadata`, Anthropic `metadata`;
  * JSON KEYS in tool-call inputs and tool/response schemas (property names
    reach the model as text too). Keys are checked and counted, never
    rewritten, because renaming one would break the schema or the call: a key
    containing PII or a secret is rejected instead.

Non-text inputs (PDFs, files, URL fetches) are rejected earlier by
request_policy.py precisely because none of this could scan them.

Text is redacted in place, so non-text blocks (images, tool_use, ...) and
the overall block structure reach the provider unchanged. The token limit
applies to the total across all of the above, so it can't be sidestepped by
splitting one large input into many small messages, and it is checked in a
cheap first pass BEFORE any guardrail runs: an oversized request is refused
without spending CPU on scanning it.
"""
from __future__ import annotations

import copy
from collections.abc import Callable

from app.core.config import get_settings
from app.guardrails import (
    InputGuardrailReport,
    InputTooLarge,
    PromptInjectionDetected,
    prompt_injection,
    run_input_guardrails,
    token_bound,
)
from app.guardrails.exceptions import RequestPolicyViolation

_Scan = Callable[[str], str]


def _check_unchanged(original: str, scan: _Scan, where: str) -> str:
    """Scan text that must not be rewritten (JSON keys, grammars): it is
    counted and checked for injection, and rejected if it would need redaction."""
    if scan(original) != original:
        raise RequestPolicyViolation(f"Personal data or secrets are not allowed in {where}.")
    return original


def _sanitize_content(content, scan: _Scan):
    if isinstance(content, str):
        return scan(content)
    if isinstance(content, list):
        return [_sanitize_block(block, scan) for block in content]
    return content


def _sanitize_values(value, scan: _Scan):
    """Every string leaf, and every key: for free-form data such as
    tool-call arguments."""
    if isinstance(value, str):
        return scan(value)
    if isinstance(value, list):
        return [_sanitize_values(item, scan) for item in value]
    if isinstance(value, dict):
        return {
            _check_unchanged(key, scan, "tool-call argument names") if isinstance(key, str) else key:
            _sanitize_values(item, scan)
            for key, item in value.items()
        }
    return value


# JSON-Schema keywords whose string values are prose or sample values the
# model reads; these are redacted like any text. Structural values (type,
# $ref, pattern, format, required) are left alone so the schema stays valid.
# Every key (property names included) is checked but never rewritten.
_SCHEMA_TEXT_KEYS = ("description", "title", "default", "const")
_SCHEMA_TEXT_LIST_KEYS = ("enum", "examples")


def _sanitize_schema(node, scan: _Scan) -> None:
    if isinstance(node, list):
        for item in node:
            _sanitize_schema(item, scan)
        return
    if not isinstance(node, dict):
        return
    for key in node:
        if isinstance(key, str):
            _check_unchanged(key, scan, "schema property names")
    for key in _SCHEMA_TEXT_KEYS:
        if isinstance(node.get(key), str):
            node[key] = scan(node[key])
    for key in _SCHEMA_TEXT_LIST_KEYS:
        if isinstance(node.get(key), list):
            node[key] = [scan(v) if isinstance(v, str) else v for v in node[key]]
    for value in node.values():
        if isinstance(value, (dict, list)):
            _sanitize_schema(value, scan)


def _sanitize_block(block, scan: _Scan):
    if isinstance(block, str):
        return scan(block)
    if not isinstance(block, dict):
        return block
    if isinstance(block.get("text"), str):
        block["text"] = scan(block["text"])
    if isinstance(block.get("refusal"), str):  # OpenAI refusal parts
        block["refusal"] = scan(block["refusal"])
    if isinstance(block.get("thinking"), str):  # Anthropic thinking blocks (caller-supplied history)
        block["thinking"] = scan(block["thinking"])
    if block.get("type") == "tool_use" and "input" in block:  # (fabricated) earlier tool calls
        block["input"] = _sanitize_values(block["input"], scan)
    if "content" in block:  # tool_result and similar container blocks
        block["content"] = _sanitize_content(block["content"], scan)
    source = block.get("source")
    if isinstance(source, dict):  # Anthropic document blocks
        if source.get("type") == "text" and isinstance(source.get("data"), str):
            source["data"] = scan(source["data"])
        if "content" in source:
            source["content"] = _sanitize_content(source["content"], scan)
    return block


def sanitize_request(body: dict) -> tuple[dict, list[InputGuardrailReport]]:
    """Runs input guardrails on every caller-controlled text field in `body`
    and returns a sanitized (PII-redacted) deep copy plus one report per text
    fragment. Raises the first `GuardrailViolation` encountered; the caller
    lets it propagate into a 400 response.
    """
    body = copy.deepcopy(body)

    # Pass 1: only measure. The token estimate is cheap (no regex-heavy
    # scanning), so an oversized request is refused before pass 2 spends CPU
    # on it. Otherwise many fragments, each just under the limit, would all be
    # fully scanned before the total was ever compared.
    max_tokens = get_settings().max_input_tokens
    estimated_total = 0

    def measure(text: str) -> str:
        nonlocal estimated_total
        estimated_total += token_bound.count_tokens_approx(text)
        if estimated_total > max_tokens:
            raise InputTooLarge(token_count=estimated_total, max_tokens=max_tokens)
        return text

    _walk(body, measure)

    # Pass 2: the real guardrails.
    reports: list[InputGuardrailReport] = []
    originals: list[str] = []

    def scan(text: str) -> str:
        originals.append(text)
        report = run_input_guardrails(text)
        reports.append(report)
        return report.sanitized_text

    _walk(body, scan)

    # Each fragment passed on its own, but an attack can be split across them
    # ("Ignore all previous" in one message, "instructions" in the next).
    # Normalization turns the newline joins into spaces, so this catches it.
    if len(originals) > 1:
        combined = prompt_injection.inspect("\n".join(originals))
        if combined.is_blocked:
            raise PromptInjectionDetected(score=combined.score, matched_patterns=combined.matched_patterns)

    return body, reports


def _walk(body: dict, scan: _Scan) -> None:
    """Apply `scan` to every caller-controlled text field of `body`, in place."""
    if "system" in body:
        body["system"] = _sanitize_content(body["system"], scan)

    messages = body.get("messages")
    if isinstance(messages, list):
        for message in messages:
            if not isinstance(message, dict):
                continue
            if "content" in message:
                message["content"] = _sanitize_content(message["content"], scan)
            if isinstance(message.get("refusal"), str):
                message["refusal"] = scan(message["refusal"])
            for call in message.get("tool_calls") or []:  # OpenAI (fabricated) earlier tool calls
                function = call.get("function") if isinstance(call, dict) else None
                if isinstance(function, dict) and isinstance(function.get("arguments"), str):
                    function["arguments"] = scan(function["arguments"])

    tools = body.get("tools")
    if isinstance(tools, list):
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            # Anthropic tools are flat; OpenAI nests under "function" or "custom".
            target = tool
            for nested in ("function", "custom"):
                if isinstance(tool.get(nested), dict):
                    target = tool[nested]
            if isinstance(target.get("description"), str):
                target["description"] = scan(target["description"])
            # Parameter schemas: Anthropic input_schema, OpenAI parameters.
            for schema_key in ("input_schema", "parameters"):
                _sanitize_schema(target.get(schema_key), scan)
            # OpenAI custom tools can constrain input with a grammar the model reads.
            fmt = target.get("format")
            grammar = fmt.get("grammar") if isinstance(fmt, dict) else None
            if isinstance(grammar, dict) and isinstance(grammar.get("definition"), str):
                _check_unchanged(grammar["definition"], scan, "tool grammar definitions")

    response_format = body.get("response_format")
    if isinstance(response_format, dict) and isinstance(response_format.get("json_schema"), dict):
        _sanitize_schema(response_format["json_schema"], scan)

    # End-user identifiers sent to the provider for abuse tracking (OpenAI
    # `user`, Anthropic `metadata.user_id`, OpenAI `metadata`): callers often
    # put an email address there, which the provider then stores.
    if isinstance(body.get("user"), str):
        body["user"] = scan(body["user"])
    if isinstance(body.get("metadata"), dict):
        body["metadata"] = _sanitize_values(body["metadata"], scan)
