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


def inspect_output(payload: dict) -> OutputInspectionFinding:
    settings = get_settings()
    strings: list[str] = []
    _collect_strings(payload, strings)
    combined = "\n".join(strings)

    reasons: list[str] = []

    secret_texts = _secret_variants(combined)
    for label, pattern in _SECRET_PATTERNS:
        if any(pattern.search(text) for text in secret_texts):
            reasons.append(f"secret_leak:{label}")

    code = "\n".join(_code_regions(combined))
    insecure_code_hits = [label for label, pattern in _INSECURE_CODE_PATTERNS if pattern.search(code)]
    if insecure_code_hits:
        reasons.extend(f"insecure_code:{label}" for label in insecure_code_hits)

    secret_hit = any(r.startswith("secret_leak:") for r in reasons)
    code_hit = any(r.startswith("insecure_code:") for r in reasons)
    blocked = secret_hit or (code_hit and settings.block_insecure_code_output)

    return OutputInspectionFinding(blocked=blocked, reasons=reasons)
