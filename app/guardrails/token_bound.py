"""Token-bound validation (Context/Buffer Overflow prevention).

Rather than depend on a specific provider's exact BPE tokenizer (Anthropic
and OpenAI use different ones, and downloading tokenizer files at runtime
would make the gateway depend on network access it may not have), this uses
a fast, dependency-free approximation biased to OVER-count rather than let an
oversized payload through. This is a pre-flight guard, not a billing meter.

Two estimates, and the larger one wins:

  * words: word/punctuation runs x 1.3. Accurate for normal prose.
  * characters: about 3 non-space ASCII characters, or 2 non-ASCII
    characters, per token. Counting words alone let "words" with no spaces
    through almost for free: 450 KB of random letters, or 300,000 Chinese
    characters, counted as 2 tokens while the provider bills a huge number.
    The character estimate keeps every input within a small factor of what
    the provider actually counts.
"""
from __future__ import annotations

import re

from app.guardrails.exceptions import InputTooLarge

_TOKEN_RE = re.compile(r"\w+|[^\w\s]", re.UNICODE)

# Real BPE tokenizers typically produce somewhat more tokens than a naive
# word/punctuation split (subword splitting, whitespace-prefix tokens).
_SAFETY_MULTIPLIER = 1.3
_ASCII_CHARS_PER_TOKEN = 3
_NON_ASCII_CHARS_PER_TOKEN = 2


def count_tokens_approx(text: str) -> int:
    by_words = int(len(_TOKEN_RE.findall(text)) * _SAFETY_MULTIPLIER)
    # Counted with C-level str/bytes operations: this runs on every fragment
    # of every request, including deliberately huge ones.
    ascii_only = text.encode("ascii", "ignore")
    non_ascii = len(text) - len(ascii_only)
    ascii_visible = len(ascii_only) - sum(ascii_only.count(ws) for ws in b" \t\n\r\x0b\x0c")
    by_chars = ascii_visible // _ASCII_CHARS_PER_TOKEN + non_ascii // _NON_ASCII_CHARS_PER_TOKEN
    return max(by_words, by_chars) + 1


def validate_input_size(text: str, max_tokens: int) -> int:
    """Returns the estimated token count, or raises InputTooLarge."""
    count = count_tokens_approx(text)
    if count > max_tokens:
        raise InputTooLarge(token_count=count, max_tokens=max_tokens)
    return count
