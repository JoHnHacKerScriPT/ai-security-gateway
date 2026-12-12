"""PII & Data Loss Prevention (DLP).

Detects and redacts, before a request ever reaches an upstream AI provider:
  * secrets and credentials (API keys, tokens, private keys: the same list
    output inspection uses, see secret_patterns.py) so a user pasting a key
    into a prompt doesn't hand it to the provider
  * emails
  * IBANs (any country, ISO 13616 mod-97 validated; e.g. GR + 25 chars)
  * credit card numbers (13-19 digits, Luhn-validated)
  * ΑΜΚΑ (Greek social security number: 11 digits, DDMMYY birth date + Luhn)
  * phone numbers (Greek mobile/landline + generic international/E.164)
  * ΑΦΜ (Greek tax registration number, 9 digits, checksum-validated)

Matches are replaced with a stable placeholder (e.g. "[EMAIL_REDACTED_1]")
so the redacted text is still coherent for the model, and the mapping is
returned to the caller for audit logging (never sent upstream).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from app.guardrails.secret_patterns import SECRET_PATTERNS

# Country code, 2 check digits, then 11-30 alphanumerics, optionally in
# space-separated groups of 4 (the printed format).
# Case-insensitive: people type "gr16 0110 ..." too; the mod-97 check still
# filters out random letter/digit runs.
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b", re.IGNORECASE)

_AMKA_RE = re.compile(r"(?<!\d)\d{11}(?!\d)")

# The lookbehind lets a match start only at the BEGINNING of a run of
# local-part characters. Without it the regex retried from every character of
# a long run like "a.a.a.a..." with no "@", which takes quadratic time: a 1 MB
# request of such text froze the event loop for seconds.
_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b")

# Greek mobile (69XXXXXXXX), Greek landline (2XXXXXXXXX), or a generic
# international number with an optional country code and 7-15 digits.
# Also an area or country code in parentheses: "(210) 123-4567", "(+30) 6941234567".
_PHONE_RE = re.compile(
    r"(?<![\w)])\(\+?\d{1,4}\)[ .-]?\d{3,4}(?:[ .-]?\d{2,4}){1,3}(?!\d)"
    r"|(?<!\d)(?:\+?30\s?)?(?:69\d{8}|2\d{9})(?!\d)"
    r"|(?<!\d)\+\d{1,3}[ .-]?\(?\d{2,4}\)?(?:[ .-]?\d{2,4}){2,4}(?!\d)"
)

# Digit groups separated by spaces, dashes or dots ("4111.1111.1111.1111").
_CREDIT_CARD_RE = re.compile(r"(?<!\d)(?:\d[ .-]?){13,19}(?!\d)")

_AFM_RE = re.compile(r"(?<!\d)\d{9}(?!\d)")


def _luhn_valid(digits: str) -> bool:
    total = 0
    reversed_digits = digits[::-1]
    for i, ch in enumerate(reversed_digits):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _iban_valid(candidate: str) -> bool:
    """ISO 13616: move the first 4 chars to the end, letters -> 10..35, the
    resulting number mod 97 must be 1. Rejects random letter/digit runs."""
    iban = candidate.replace(" ", "")
    if not 15 <= len(iban) <= 34:
        return False
    rearranged = iban[4:] + iban[:4]
    return int("".join(str(int(ch, 36)) for ch in rearranged)) % 97 == 1


def _amka_valid(digits: str) -> bool:
    """ΑΜΚΑ: first 6 digits are the birth date (DDMMYY), whole number passes
    Luhn. The date check filters out most random 11-digit numbers."""
    day, month = int(digits[0:2]), int(digits[2:4])
    return 1 <= day <= 31 and 1 <= month <= 12 and _luhn_valid(digits)


def _afm_valid(digits: str) -> bool:
    """Greek ΑΦΜ checksum: weighted sum of the first 8 digits mod 11 mod 10
    must equal the 9th digit. Filters out plain 9-digit numbers (phone
    fragments, IDs) that aren't really a ΑΦΜ."""
    if len(digits) != 9 or digits == "0" * 9:
        return False
    total = sum(int(d) * (2 ** (8 - i)) for i, d in enumerate(digits[:8]))
    return (total % 11) % 10 == int(digits[8])


@dataclass
class PIIMatch:
    kind: str
    original: str
    placeholder: str


@dataclass
class RedactionResult:
    redacted_text: str
    matches: list[PIIMatch] = field(default_factory=list)

    @property
    def has_pii(self) -> bool:
        return bool(self.matches)


def redact(text: str) -> RedactionResult:
    matches: list[PIIMatch] = []
    counters: dict[str, int] = {}

    def _next_placeholder(kind: str) -> str:
        counters[kind] = counters.get(kind, 0) + 1
        return f"[{kind}_REDACTED_{counters[kind]}]"

    def _sub_email(m: re.Match) -> str:
        placeholder = _next_placeholder("EMAIL")
        matches.append(PIIMatch("EMAIL", m.group(0), placeholder))
        return placeholder

    def _sub_credit_card(m: re.Match) -> str:
        digits = re.sub(r"[ .-]", "", m.group(0))
        if not (13 <= len(digits) <= 19) or not _luhn_valid(digits):
            return m.group(0)
        placeholder = _next_placeholder("CREDIT_CARD")
        matches.append(PIIMatch("CREDIT_CARD", m.group(0), placeholder))
        return placeholder

    def _sub_afm(m: re.Match) -> str:
        if not _afm_valid(m.group(0)):
            return m.group(0)
        placeholder = _next_placeholder("AFM")
        matches.append(PIIMatch("AFM", m.group(0), placeholder))
        return placeholder

    def _sub_phone(m: re.Match) -> str:
        placeholder = _next_placeholder("PHONE")
        matches.append(PIIMatch("PHONE", m.group(0), placeholder))
        return placeholder

    def _sub_secret(m: re.Match) -> str:
        placeholder = _next_placeholder("SECRET")
        matches.append(PIIMatch("SECRET", m.group(0), placeholder))
        return placeholder

    def _sub_validated(kind: str, is_valid):
        def _sub(m: re.Match) -> str:
            if not is_valid(m.group(0)):
                return m.group(0)
            placeholder = _next_placeholder(kind)
            matches.append(PIIMatch(kind, m.group(0), placeholder))
            return placeholder

        return _sub

    # Order matters:
    #  * secrets first: a key can contain digit runs the number patterns
    #    below would otherwise chew up, leaving the rest of the key behind;
    #  * IBAN before card numbers, since an IBAN's digits can pass Luhn;
    #  * longer digit runs (cards 13-19, ΑΜΚΑ 11) before phone (10) and ΑΦΜ (9).
    for _label, pattern in SECRET_PATTERNS:
        text = pattern.sub(_sub_secret, text)
    text = _EMAIL_RE.sub(_sub_email, text)
    text = _IBAN_RE.sub(_sub_validated("IBAN", _iban_valid), text)
    text = _CREDIT_CARD_RE.sub(_sub_credit_card, text)
    text = _AMKA_RE.sub(_sub_validated("AMKA", _amka_valid), text)
    text = _PHONE_RE.sub(_sub_phone, text)
    text = _AFM_RE.sub(_sub_afm, text)

    return RedactionResult(redacted_text=text, matches=matches)
