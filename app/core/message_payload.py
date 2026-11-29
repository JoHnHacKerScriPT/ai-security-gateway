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
    input, OpenAI `tool_calls[].function.arguments`) and refusal texts.

Non-text inputs (PDFs, files, URL fetches) are rejected earlier by
request_policy.py precisely because none of this could scan them.

Text is redacted in place, so non-text blocks (images, tool_use, ...) and
the overall block structure reach the provider unchanged. The token limit
applies to the total across all of the above, so it can't be sidestepped by
splitting one large input into many small messages.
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
)

_Scan = Callable[[str], str]


def _sanitize_content(content, scan: _Scan):
    if isinstance(content, str):
        return scan(content)
    if isinstance(content, list):
        return [_sanitize_block(block, scan) for block in content]
    return content


def _sanitize_values(value, scan: _Scan):
    """Every string leaf: for free-form data such as tool-call arguments."""
    if isinstance(value, str):
        return scan(value)
    if isinstance(value, list):
        return [_sanitize_values(item, scan) for item in value]
    if isinstance(value, dict):
        return {key: _sanitize_values(item, scan) for key, item in value.items()}
    return value


# JSON-Schema keywords whose string values are prose or sample values the
# model reads. Structural keywords (type, $ref, pattern, format, required,
# property names) are left alone so the schema stays valid.
_SCHEMA_TEXT_KEYS = ("description", "title", "default", "const")
_SCHEMA_TEXT_LIST_KEYS = ("enum", "examples")


def _sanitize_schema(node, scan: _Scan) -> None:
    if isinstance(node, list):
        for item in node:
            _sanitize_schema(item, scan)
        return
    if not isinstance(node, dict):
        return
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
    reports: list[InputGuardrailReport] = []
    originals: list[str] = []

    def scan(text: str) -> str:
        originals.append(text)
        report = run_input_guardrails(text)
        reports.append(report)
        return report.sanitized_text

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
            target = tool["function"] if isinstance(tool.get("function"), dict) else tool
            if isinstance(target.get("description"), str):
                target["description"] = scan(target["description"])
            # Parameter schemas: Anthropic input_schema, OpenAI parameters.
            for schema_key in ("input_schema", "parameters"):
                _sanitize_schema(target.get(schema_key), scan)

    response_format = body.get("response_format")
    if isinstance(response_format, dict) and isinstance(response_format.get("json_schema"), dict):
        _sanitize_schema(response_format["json_schema"], scan)

    max_tokens = get_settings().max_input_tokens
    total_tokens = sum(r.token_count for r in reports)
    if total_tokens > max_tokens:
        raise InputTooLarge(token_count=total_tokens, max_tokens=max_tokens)

    # Each fragment passed on its own, but an attack can be split across them
    # ("Ignore all previous" in one message, "instructions" in the next).
    # Normalization turns the newline joins into spaces, so this catches it.
    if len(originals) > 1:
        combined = prompt_injection.inspect("\n".join(originals))
        if combined.is_blocked:
            raise PromptInjectionDetected(score=combined.score, matched_patterns=combined.matched_patterns)

    return body, reports
