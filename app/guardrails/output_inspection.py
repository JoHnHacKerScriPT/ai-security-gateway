"""Output inspection (Layer 4): scans whatever the upstream AI model
returned, BEFORE it reaches the caller, for two OWASP LLM06-style risks.

  * Secret & credential leak detection — API keys, AWS credentials, SSH
    private keys, hardcoded passwords the model may have echoed back
    (from its training data, from a prior turn, or hallucinated-but-real-
    looking).
  * Insecure code guard — dangerous constructs (`eval`, `exec`, shell-outs
    with `shell=True`, etc.) that would introduce a vulnerability if the
    caller pastes the response straight into their own application.

Works against the raw upstream JSON payload by recursively collecting every
string value in it, so it doesn't need to know each provider's exact
response schema (Anthropic's `content` blocks vs. OpenAI's `choices`).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from app.core.config import get_settings
from app.guardrails.secret_patterns import SECRET_PATTERNS as _SECRET_PATTERNS

_INSECURE_CODE_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("python_eval", re.compile(r"\beval\s*\(")),
    ("python_exec", re.compile(r"\bexec\s*\(")),
    ("os_system", re.compile(r"\bos\.system\s*\(")),
    ("os_popen", re.compile(r"\bos\.popen\s*\(")),
    ("subprocess_shell_true", re.compile(r"\bsubprocess\.(run|call|Popen)\([^)]*shell\s*=\s*True")),
    ("js_child_process_exec", re.compile(r"\bchild_process\.exec(Sync)?\s*\(")),
    ("js_eval", re.compile(r"(?<![\w.])eval\s*\(")),
    ("sql_string_concat_format", re.compile(r"(?i)(SELECT|INSERT|UPDATE|DELETE)\b[^;\n]{0,80}%s")),
]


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

    for label, pattern in _SECRET_PATTERNS:
        if pattern.search(combined):
            reasons.append(f"secret_leak:{label}")

    insecure_code_hits = [label for label, pattern in _INSECURE_CODE_PATTERNS if pattern.search(combined)]
    if insecure_code_hits:
        reasons.extend(f"insecure_code:{label}" for label in insecure_code_hits)

    secret_hit = any(r.startswith("secret_leak:") for r in reasons)
    code_hit = any(r.startswith("insecure_code:") for r in reasons)
    blocked = secret_hit or (code_hit and settings.block_insecure_code_output)

    return OutputInspectionFinding(blocked=blocked, reasons=reasons)
