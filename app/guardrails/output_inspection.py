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
  * Code patterns run on the WHOLE answer: code written in prose
    ("Quick version: os.system(user_input)") is still code. Mentions
    without an argument ("never use eval()") don't match.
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

# Numbers that are only personal data in context. In answers, an AFM (9
# digits), card number or AMKA is only redacted next to a keyword: about 10%
# of ANY 9- or 16-digit number passes their checksums, and silently turning a
# computed result into "[AFM_REDACTED_1]" gives the user a wrong answer.
# Emails, IBANs (mod-97 + country code) and secrets are unambiguous.
_ANSWER_CONTEXT_KEYWORDS = {
    "AFM": re.compile(r"α\.?φ\.?μ|\bafm\b|tax\s*(id|number|no)|\bvat\b|\btin\b|φορολογικ", re.IGNORECASE),
    "CREDIT_CARD": re.compile(
        r"card|κ[άα]ρτ|visa|mastercard|amex|maestro|credit|debit|πιστωτικ|χρεωστικ|\bcc\b|\bpan\b", re.IGNORECASE
    ),
    "AMKA": re.compile(r"α\.?μ\.?κ\.?α|\bamka\b|social\s*security|\bssn\b|ασφαλισ", re.IGNORECASE),
    # Only for a bare run of digits: "+30 694 123 4567" or "(210) 123-4567" is
    # clearly a phone number, "2147483647" probably isn't.
    "PHONE": re.compile(r"τηλ|phone|\btel\b|mobile|κινητ|\bcall\b|καλ[έε]στε|whatsapp|viber|\bfax\b", re.IGNORECASE),
}


def _secret_variants(text: str) -> list[str]:
    variants = [text]
    joined = _SPACED_CHARS_RE.sub(lambda m: m.group(0).replace(" ", ""), text)
    if joined != text:
        variants.append(joined)
    variants.extend(decode_base64_blobs(text))
    return variants


def _needs_context(kind: str, original: str) -> bool:
    if kind == "PHONE":
        return original.isdigit()
    return kind in _ANSWER_CONTEXT_KEYWORDS


def _has_context(kind: str, text: str, start: int, end: int, window: int = 40) -> bool:
    return bool(_ANSWER_CONTEXT_KEYWORDS[kind].search(text[max(0, start - window):end + window]))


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

    insecure_code_hits = [label for label, pattern in _INSECURE_CODE_PATTERNS if pattern.search(combined)]
    if insecure_code_hits:
        reasons.extend(f"insecure_code:{label}" for label in insecure_code_hits)

    secret_hit = any(r.startswith("secret_leak:") for r in reasons)
    # The canary is proof; a verbatim match can also be a legitimate quote
    # (RAG documents in the system prompt), so it can be set to log only.
    prompt_hit = "system_prompt_leak:canary" in reasons or (
        "system_prompt_leak:verbatim" in reasons and settings.system_prompt_leak_action == "block"
    )
    code_hit = any(r.startswith("insecure_code:") for r in reasons)
    blocked = secret_hit or prompt_hit or (code_hit and settings.block_insecure_code_output)

    return OutputInspectionFinding(blocked=blocked, reasons=reasons)


# ---------------------------------------------------------------- rewriting


@dataclass
class OutputSanitization:
    images_removed: int = 0
    links_neutralized: int = 0
    html_neutralized: bool = False
    pii_kinds: list[str] = field(default_factory=list)
    # Something would still render dangerously after rewriting: block.
    unsafe: bool = False

    @property
    def changed(self) -> bool:
        return bool(self.images_removed or self.links_neutralized or self.html_neutralized or self.pii_kinds)


def _keep_unless_context(kind: str, m) -> bool:
    return _needs_context(kind, m.group(0)) and not _has_context(kind, m.string, m.start(), m.end())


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
        summary.html_neutralized = summary.html_neutralized or exfil.html_neutralized
        summary.unsafe = summary.unsafe or exfil.unsafe
        text = exfil.text
        if settings.redact_output_pii:
            redaction = pii_dlp.redact(text, keep=_keep_unless_context)
            kinds.update(m.kind for m in redaction.matches)
            text = redaction.redacted_text
        container[key] = text
    summary.pii_kinds = sorted(kinds)
    return summary
