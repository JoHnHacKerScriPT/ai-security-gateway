"""Request policy: what a caller is allowed to ask the upstream provider for.

The gateway pays for every upstream call with its own provider key, so the
request body is NOT passed through blindly (OWASP LLM10, Unbounded
Consumption). Each provider has:

  * an allow-list of top-level fields: anything else (server-side tools,
    `mcp_servers`, `service_tier`, audio, web search, ...) is rejected
    rather than silently billed;
  * an optional model allow-list (ALLOWED_*_MODELS);
  * a cap on output tokens (MAX_OUTPUT_TOKENS);
  * no streaming, because a streamed response would reach the caller before
    output inspection (Layer 4) could look at it;
  * `messages` must be a non-empty list, so the input guardrails always have
    something well-formed to inspect;
  * only content the guardrails can actually read: text-bearing blocks.
    PDFs, files, audio and anything the PROVIDER fetches from a URL would
    reach the model without ever passing the prompt-injection or DLP scan,
    so they are rejected. Images are opt-in (ALLOW_IMAGE_INPUTS) and only
    inline (base64 / data: URL), never fetched from a URL;
  * a cap on JSON nesting depth, so pathological nesting is a clean 400
    instead of exhausting recursion in the guardrails.
"""
from __future__ import annotations

from app.core.config import get_settings
from app.guardrails.exceptions import RequestPolicyViolation

MAX_JSON_DEPTH = 32
# Caller-supplied strings echoed in error messages (and so in the logs) are
# cut to this length, so a 1 MB "model" name can't flood either.
_MAX_ECHO_CHARS = 64
_MAX_ECHOED_FIELDS = 10

# Anthropic content block types the guardrails know how to scan. "document"
# is further restricted to plain-text sources below.
_ANTHROPIC_TEXT_BLOCK_TYPES = frozenset(
    {"text", "tool_use", "tool_result", "thinking", "redacted_thinking", "document"}
)
_ANTHROPIC_SCANNABLE_DOCUMENT_SOURCES = frozenset({"text", "content"})

# OpenAI chat content part types the guardrails can scan.
_OPENAI_TEXT_PART_TYPES = frozenset({"text", "refusal"})


def _echo(value) -> str:
    text = str(value)
    return text if len(text) <= _MAX_ECHO_CHARS else text[:_MAX_ECHO_CHARS] + "..."


def _check_depth(body: dict) -> None:
    # Iterative on purpose: this guard itself must not recurse.
    stack = [(body, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > MAX_JSON_DEPTH:
            raise RequestPolicyViolation(f"Request JSON is nested deeper than {MAX_JSON_DEPTH} levels.")
        children = node.values() if isinstance(node, dict) else node if isinstance(node, list) else ()
        stack.extend((child, depth + 1) for child in children if isinstance(child, (dict, list)))


def _blocks_of(content) -> list:
    return content if isinstance(content, list) else []


def _check_anthropic_blocks(blocks: list, allow_images: bool) -> None:
    for block in blocks:
        if not isinstance(block, dict):
            raise RequestPolicyViolation("Content blocks must be objects.")
        block_type = block.get("type")
        if block_type == "image":
            source = block.get("source")
            if not allow_images:
                raise RequestPolicyViolation("Image inputs are disabled on this gateway (ALLOW_IMAGE_INPUTS).")
            if not isinstance(source, dict) or source.get("type") != "base64":
                raise RequestPolicyViolation("Images must be sent inline as base64, not fetched from a URL.")
            continue
        if block_type not in _ANTHROPIC_TEXT_BLOCK_TYPES:
            raise RequestPolicyViolation(
                f"Content block type '{_echo(block_type)}' can't be inspected by the gateway and is not allowed."
            )
        if block_type == "document":
            source = block.get("source")
            if not isinstance(source, dict) or source.get("type") not in _ANTHROPIC_SCANNABLE_DOCUMENT_SOURCES:
                raise RequestPolicyViolation(
                    "Only plain-text documents are allowed: PDFs, files and URL documents can't be inspected."
                )
            if source.get("type") == "content":
                _check_anthropic_blocks(_blocks_of(source.get("content")), allow_images)
        if block_type == "tool_result":
            _check_anthropic_blocks(_blocks_of(block.get("content")), allow_images)


def _check_openai_parts(parts: list, allow_images: bool) -> None:
    for part in parts:
        if not isinstance(part, dict):
            raise RequestPolicyViolation("Content parts must be objects.")
        part_type = part.get("type")
        if part_type == "image_url":
            image = part.get("image_url")
            url = image.get("url") if isinstance(image, dict) else None
            if not allow_images:
                raise RequestPolicyViolation("Image inputs are disabled on this gateway (ALLOW_IMAGE_INPUTS).")
            if not isinstance(url, str) or not url.startswith("data:image/"):
                raise RequestPolicyViolation("Images must be sent inline as a data: URL, not fetched from a URL.")
            continue
        if part_type not in _OPENAI_TEXT_PART_TYPES:
            raise RequestPolicyViolation(
                f"Content part type '{_echo(part_type)}' can't be inspected by the gateway and is not allowed."
            )

_ANTHROPIC_ALLOWED_FIELDS = frozenset(
    {
        "model",
        "messages",
        "system",
        "max_tokens",
        "metadata",
        "stop_sequences",
        "stream",
        "temperature",
        "top_p",
        "top_k",
        "tools",
        "tool_choice",
        "thinking",
    }
)

_OPENAI_ALLOWED_FIELDS = frozenset(
    {
        "model",
        "messages",
        "max_tokens",
        "max_completion_tokens",
        "n",
        "stop",
        "stream",
        "temperature",
        "top_p",
        "presence_penalty",
        "frequency_penalty",
        "logit_bias",
        "logprobs",
        "top_logprobs",
        "seed",
        "user",
        "tools",
        "tool_choice",
        "parallel_tool_calls",
        "response_format",
        "reasoning_effort",
    }
)

# Only tools the CALLER executes. Provider-executed tools (Anthropic
# web_search / code_execution, ...) cost extra and reach out to the internet.
_OPENAI_ALLOWED_TOOL_TYPES = frozenset({"function", "custom"})


def _check_common(body: dict, allowed_fields: frozenset[str], model_allowlist: frozenset[str]) -> None:
    _check_depth(body)

    unknown = sorted(set(body) - allowed_fields)
    if unknown:
        listed = ", ".join(_echo(name) for name in unknown[:_MAX_ECHOED_FIELDS])
        more = f" (+{len(unknown) - _MAX_ECHOED_FIELDS} more)" if len(unknown) > _MAX_ECHOED_FIELDS else ""
        raise RequestPolicyViolation(f"Fields not allowed through the gateway: {listed}{more}.")

    if body.get("stream"):
        raise RequestPolicyViolation("Streaming is not supported: responses must be inspected before delivery.")

    model = body.get("model")
    if not isinstance(model, str) or not model:
        raise RequestPolicyViolation("'model' must be a non-empty string.")
    if model_allowlist and model not in model_allowlist:
        raise RequestPolicyViolation(f"Model '{_echo(model)}' is not allowed by this gateway.")

    messages = body.get("messages")
    if not isinstance(messages, list) or not messages:
        raise RequestPolicyViolation("'messages' must be a non-empty list.")

    tools = body.get("tools")
    if tools is not None and not isinstance(tools, list):
        raise RequestPolicyViolation("'tools' must be a list.")


def _check_token_cap(body: dict, field: str, cap: int) -> None:
    value = body[field]
    # bool is a subclass of int; reject it explicitly.
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= cap:
        raise RequestPolicyViolation(f"'{field}' must be an integer between 1 and {cap}.")


def enforce_anthropic_policy(body: dict) -> dict:
    settings = get_settings()
    _check_common(body, _ANTHROPIC_ALLOWED_FIELDS, settings.anthropic_model_allowlist)

    if "max_tokens" not in body:
        raise RequestPolicyViolation("'max_tokens' is required.")
    _check_token_cap(body, "max_tokens", settings.max_output_tokens)

    for tool in body.get("tools") or []:
        if not isinstance(tool, dict) or tool.get("type", "custom") != "custom":
            raise RequestPolicyViolation("Only custom (client-executed) tools are allowed.")

    allow_images = settings.allow_image_inputs
    _check_anthropic_blocks(_blocks_of(body.get("system")), allow_images)
    for message in body["messages"]:
        if not isinstance(message, dict):
            raise RequestPolicyViolation("Each message must be an object.")
        _check_anthropic_blocks(_blocks_of(message.get("content")), allow_images)
    return body


def enforce_openai_policy(body: dict) -> dict:
    settings = get_settings()
    _check_common(body, _OPENAI_ALLOWED_FIELDS, settings.openai_model_allowlist)

    body = dict(body)
    token_fields = [f for f in ("max_tokens", "max_completion_tokens") if f in body]
    for field in token_fields:
        _check_token_cap(body, field, settings.max_output_tokens)
    if not token_fields:
        # Without a cap OpenAI generates up to the model's own maximum.
        body["max_completion_tokens"] = settings.max_output_tokens

    if body.get("n", 1) != 1:
        raise RequestPolicyViolation("'n' must be 1: multiple completions multiply the cost.")

    for tool in body.get("tools") or []:
        if not isinstance(tool, dict) or tool.get("type") not in _OPENAI_ALLOWED_TOOL_TYPES:
            raise RequestPolicyViolation("Only function/custom (client-executed) tools are allowed.")

    for message in body["messages"]:
        if not isinstance(message, dict):
            raise RequestPolicyViolation("Each message must be an object.")
        _check_openai_parts(_blocks_of(message.get("content")), settings.allow_image_inputs)
    return body
