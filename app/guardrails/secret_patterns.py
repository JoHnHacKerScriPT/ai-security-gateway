"""Credential/secret patterns, shared by input DLP (redact before a prompt
reaches the provider) and output inspection (block a response that leaks
one). One list, so a format added here is covered in both directions.

Formats are matched by their published prefixes. Generic "password = '...'"
style assignments are covered too, as a catch-all for unprefixed secrets.
"""
from __future__ import annotations

import re

SECRET_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("aws_secret_access_key", re.compile(r"(?i)aws_secret_access_key\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{40}['\"]?")),
    ("anthropic_api_key", re.compile(r"\bsk-ant-[A-Za-z0-9\-_]{20,}")),
    # Legacy "sk-..." plus project / service-account / admin keys.
    ("openai_api_key", re.compile(r"\bsk-(?:proj-|svcacct-|admin-|None-)?[A-Za-z0-9_\-]{20,}")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("github_fine_grained_token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}")),
    ("stripe_secret_key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}")),
    ("slack_token", re.compile(r"\bxox[abeprs]-[A-Za-z0-9-]{10,}")),
    ("slack_webhook", re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{10,}")),
    (
        "private_key",
        re.compile(r"-----BEGIN (?:(?:RSA|OPENSSH|EC|DSA|ENCRYPTED|PGP) )?PRIVATE KEY(?: BLOCK)?-----"),
    ),
    (
        "generic_api_key_assignment",
        re.compile(r"(?i)\b(?:api[_-]?key|secret|access[_-]?token)\b\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]"),
    ),
    ("hardcoded_password_assignment", re.compile(r"(?i)\bpassword\b\s*[:=]\s*['\"][^'\"\n]{6,}['\"]")),
]
