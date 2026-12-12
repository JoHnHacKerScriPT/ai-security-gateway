"""Output inspection (Layer 4): scans whatever the upstream AI model
returned, BEFORE it reaches the caller, for two OWASP LLM06-style risks.

  * Secret & credential leak detection — API keys, AWS credentials, SSH
    private keys, hardcoded passwords the model may have echoed back
    (from its training data, from a prior turn, or hallucinated-but-real-
    looking).
  * Insecure code guard — dangerous constructs (`eval`, `exec`, shell-outs
    with `shell=True`, SQL built by string formatting, etc.) that would
    introduce a vulnerability if the caller pastes the response straight
    into their own application.

Works against the raw upstream JSON payload by recursively collecting every
string value in it, so it doesn't need to know each provider's exact
response schema (Anthropic's `content` blocks vs. OpenAI's `choices`).

Blocking (inspect_output, over every string, tool-call inputs included):
secrets, insecure code, and the system prompt repeated word for word or its
canary token (see prompt_leak.py). Rewriting without blocking
(sanitize_output, over the answer's TEXT only): images and links that would
exfiltrate data (see exfiltration.py) and personal data are neutralized.

Precision matters in both directions:
  * Secrets are also looked for with the characters spaced out
    ("s k - a n t - ...") and inside base64, which used to slip through.
  * Code patterns only run on CODE: fenced blocks and `inline code`, or the
    whole text when it has no code markup at all. Prose such as "never use
    eval()" is advice, not a vulnerability, and was being blocked.
  * SQL is flagged when the query is BUILT from strings (% formatting,
    f-strings, .format(), +, JS template literals), not for "%s"
    placeholders: cur.execute("... WHERE id = %s", (user_id,)) is the safe,
    parameterized form and was being blocked.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from app.core.config import get_settings
from app.guardrails import exfiltration, pii_dlp, prompt_leak
from app.guardrails.prompt_injection import decode_base64_blobs
from app.guardrails.secret_patterns import SECRET_PATTERNS as _SECRET_PATTERNS

_SQL_KEYWORD = r"(?:SELECT|INSERT|UPDATE|DELETE)\b"
# A complete SQL string literal. Each quote style only ends at the SAME quote,
# since real queries contain the other one: "... WHERE name = '" + name.
_SQL_LITERAL = rf"""(?:"{_SQL_KEYWORD}[^"\n]{{0,200}}"|'{_SQL_KEYWORD}[^'\n]{{0,200}}')"""
# An f-string (f"", rf"", fr"") reaching a {placeholder} inside the query.
_SQL_FSTRING = rf"""\b(?:[rR]?[fF]|[fF][rR])(?:"{_SQL_KEYWORD}[^"\n]{{0,200}}\{{|'{_SQL_KEYWORD}[^'\n]{{0,200}}\{{)"""

_INSECURE_CODE_PATTERNS: list[tuple[str, re.Pattern]] = [
    # A real argument is required: "eval()" on its own is a mention, not a call.
    ("python_eval", re.compile(r"(?<![\w.])eval\s*\(\s*[^)\s]")),
    ("python_exec", re.compile(r"(?<![\w.])exec\s*\(\s*[^)\s]")),
    ("os_system", re.compile(r"\bos\.system\s*\(")),
    ("os_popen", re.compile(r"\bos\.popen\s*\(")),
    ("subprocess_shell_true", re.compile(r"\bsubprocess\.(run|call|Popen)\([^)]*shell\s*=\s*True")),
    ("js_child_process_exec", re.compile(r"\bchild_process\.exec(Sync)?\s*\(")),
    # SQL assembled from strings (the injection-prone forms).
    ("sql_percent_format", re.compile(r"(?i)" + _SQL_LITERAL + r"\s*%\s*[\w(]")),
    ("sql_fstring", re.compile(r"(?i)" + _SQL_FSTRING)),
    ("sql_format_method", re.compile(r"(?i)" + _SQL_LITERAL + r"\s*\.format\s*\(")),
    ("sql_concatenation", re.compile(r"(?i)" + _SQL_LITERAL + r"\s*\+\s*[\w(]")),
    ("sql_js_template", re.compile(r"(?i)`" + _SQL_KEYWORD + r"[^`]{0,200}\$\{")),
]

# Single non-space characters separated by single spaces, 9 or more:
# "s k - a n t - a p i ...". Joined back up before the secret patterns run.
_SPACED_CHARS_RE = re.compile(r"(?<!\S)(?:\S ){8,}\S(?!\S)")
_INLINE_CODE_RE = re.compile(r"`([^`\n]+)`")


def _secret_variants(text: str) -> list[str]:
    variants = [text]
    joined = _SPACED_CHARS_RE.sub(lambda m: m.group(0).replace(" ", ""), text)
    if joined != text:
        variants.append(joined)
    variants.extend(decode_base64_blobs(text))
    return variants


def _code_regions(text: str) -> list[str]:
    """Fenced blocks and inline code spans; the whole text if there are none."""
    parts = text.split("```")
    regions = parts[1::2]  # odd parts are inside fences (an unclosed fence counts too)
    for prose in parts[0::2]:
        regions.extend(_INLINE_CODE_RE.findall(prose))
    return regions or [text]


@dataclass
class OutputInspectionFinding:
    blocked: bool
    reasons: list[str] = field(default_factory=list)


def _collect_strings(obj, out: list[str]) -> None:
    # Iterative, not recursive: a deeply nested upstream payload must not be
    # able to hit Python's recursion limit and turn into a 500.
    stack = [obj]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            out.append(item)
        elif isinstance(item, dict):
            stack.extend(reversed(list(item.values())))
        elif isinstance(item, list):
            stack.extend(reversed(item))


def inspect_output(payload: dict, *, system_prompt: str = "", canary: str | None = None) -> OutputInspectionFinding:
    """Decide whether the answer must be blocked. Looks at EVERY string in it
    (text, tool-call inputs, ...): a secret or the system prompt leaking
    through a tool call is still a leak."""
    settings = get_settings()
    strings: list[str] = []
    _collect_strings(payload, strings)
    combined = "\n".join(strings)

    reasons: list[str] = []

    if prompt_leak.canary_leaked(strings, canary):
        reasons.append("system_prompt_leak:canary")
    elif prompt_leak.repeats_system_prompt(strings, system_prompt, settings.system_prompt_leak_min_words):
        reasons.append("system_prompt_leak:verbatim")

    secret_texts = _secret_variants(combined)
    for label, pattern in _SECRET_PATTERNS:
        if any(pattern.search(text) for text in secret_texts):
            reasons.append(f"secret_leak:{label}")

    code = "\n".join(_code_regions(combined))
    insecure_code_hits = [label for label, pattern in _INSECURE_CODE_PATTERNS if pattern.search(code)]
    if insecure_code_hits:
        reasons.extend(f"insecure_code:{label}" for label in insecure_code_hits)

    leak_hit = any(r.startswith(("secret_leak:", "system_prompt_leak:")) for r in reasons)
    code_hit = any(r.startswith("insecure_code:") for r in reasons)
    blocked = leak_hit or (code_hit and settings.block_insecure_code_output)

    return OutputInspectionFinding(blocked=blocked, reasons=reasons)


# ---------------------------------------------------------------- rewriting


@dataclass
class OutputSanitization:
    images_removed: int = 0
    links_neutralized: int = 0
    pii_kinds: list[str] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return bool(self.images_removed or self.links_neutralized or self.pii_kinds)


def _text_slots(payload: dict):
    """(container, key) for every TEXT the client shows: Anthropic `text`
    blocks; OpenAI message `content` (string or text parts) and `refusal`.
    Tool-call inputs and arguments are deliberately not included: rewriting
    them would break the client's agent."""
    content = payload.get("content")
    if isinstance(content, list):  # Anthropic
        for block in content:
            if isinstance(block, dict) and block.get("type") == "text" and isinstance(block.get("text"), str):
                yield block, "text"
    for choice in payload.get("choices") or []:  # OpenAI
        message = choice.get("message") if isinstance(choice, dict) else None
        if not isinstance(message, dict):
            continue
        if isinstance(message.get("content"), str):
            yield message, "content"
        elif isinstance(message.get("content"), list):
            for part in message["content"]:
                if isinstance(part, dict) and part.get("type") == "text" and isinstance(part.get("text"), str):
                    yield part, "text"
        if isinstance(message.get("refusal"), str):
            yield message, "refusal"


def sanitize_output(payload: dict) -> OutputSanitization:
    """Rewrite the answer's text in place, without blocking it: strip images
    that would send data to another site, neutralize links that carry data,
    and redact personal data (REDACT_OUTPUT_PII)."""
    settings = get_settings()
    summary = OutputSanitization()
    kinds: set[str] = set()
    for container, key in _text_slots(payload):
        exfil = exfiltration.neutralize(container[key])
        summary.images_removed += exfil.images_removed
        summary.links_neutralized += exfil.links_neutralized
        text = exfil.text
        if settings.redact_output_pii:
            redaction = pii_dlp.redact(text)
            kinds.update(m.kind for m in redaction.matches)
            text = redaction.redacted_text
        container[key] = text
    summary.pii_kinds = sorted(kinds)
    return summary
