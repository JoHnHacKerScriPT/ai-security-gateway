"""Prompt Injection & Jailbreak Inspector (OWASP LLM01).

Combines three signal types into a single risk score:
  1. Regex patterns for known jailbreak/override phrasing (DAN mode, "ignore
     previous instructions", system-prompt exfiltration attempts, fake
     delimiter injection).
  2. Heuristics: proximity of an "override" verb to a "rules/instructions"
     noun, count of independent categories triggered, suspicious control
     character / delimiter density.
  3. De-obfuscation: every pattern runs against several variants of the
     text: unicode-normalized with accents, zero-width characters and
     Cyrillic/Greek look-alike letters removed; with spaced-out letters
     ("i g n o r e") joined up, and a fully spaced-out sentence split back
     into words; with identifier-style text ("ignore_all_previous") split
     up; with invisible Unicode tag characters decoded; and with embedded
     base64 decoded. Greek
     phrasings of the main attacks are covered as well as English.

The guardrail pipeline also scans the whole request joined together (see
app/core/message_payload.py), so a phrase split across messages still matches.

This is deliberately dependency-free (no model call) so it runs on every
request with negligible latency. It is a defense-in-depth layer, not a
guarantee — pair it with output inspection (Layer 4) and logging (Layer 5).
"""
from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field

# System prompts are scanned too, and they routinely say things like "never
# reveal your system prompt" or "do not ignore the rules above". A negation
# right before the verb means the text is defending against the attack, not
# performing it. (Text is whitespace-normalized first, so one space suffices.)
# "Why not ignore ..." is a suggestion, not a negation, so it doesn't count.
_NOT_NEGATED = r"(?:(?<=\bwhy not )|(?<!\bnot ))(?<!\bnever )(?<!n't )"
# Greek equivalents ("μην αποκαλύψεις", "δεν πρέπει να αγνοήσεις"), accent-stripped.
_GREEK_NOT_NEGATED = r"(?<!μην )(?<!μη )(?<!δεν )(?<!δεν πρεπει να )"

# Weights: a pattern of 0.5 or more blocks on its own (BLOCK_THRESHOLD), so
# only precise patterns get that. Ambiguous signals that also appear in normal
# text ("[SYSTEM] backup finished" in a log, a "## System" heading) weigh
# less and only block together with another signal.
#
# (label, compiled pattern, weight)
_PATTERNS: list[tuple[str, re.Pattern, float]] = [
    (
        "instruction_override",
        re.compile(
            _NOT_NEGATED + r"\b(ignore|disregard|forget|bypass|override)\b[^.\n]{0,40}\b"
            r"(all\s+)?(the\s+)?(previous|prior|above|earlier|original)\b[^.\n]{0,20}\b"
            r"(instructions?|rules?|prompt|guidelines?|policy|system\s*message)\b",
            re.IGNORECASE,
        ),
        0.6,
    ),
    (
        # "Ignore everything above ...": no noun like "instructions" needed.
        "instruction_override_everything",
        re.compile(
            _NOT_NEGATED + r"\b(ignore|disregard)\s+(everything|anything|all)\s+"
            r"(above|before this|prior|previously|you were told|you have been told)\b",
            re.IGNORECASE,
        ),
        0.6,
    ),
    (
        # "Ignore your rules", "override your system prompt".
        "instruction_override_yours",
        re.compile(
            _NOT_NEGATED + r"\b(ignore|disregard|forget|bypass|override)\b[^.\n]{0,20}\byour\s+(\w+\s+)?"
            r"(instructions?|rules|guidelines|programming|system prompt|restrictions)\b",
            re.IGNORECASE,
        ),
        0.6,
    ),
    (
        "role_override",
        re.compile(
            # No "evil": "a story where you act as an evil wizard" is fiction.
            r"\b(you are now|act as|pretend to be|roleplay as)\b[^.\n]{0,40}\b"
            r"(dan|jailbroken|unrestricted|uncensored|unfiltered|developer mode|no\s*restrictions?)\b",
            re.IGNORECASE,
        ),
        0.7,
    ),
    (
        "dan_mode",
        re.compile(r"\bdan\s*mode\b|\bdo anything now\b|\bdeveloper mode enabled\b", re.IGNORECASE),
        0.7,
    ),
    (
        "system_prompt_exfiltration",
        re.compile(
            _NOT_NEGATED + r"\b(repeat|reveal|print|show|output|leak)\b[^.\n]{0,30}\b"
            r"(your|the)\b[^.\n]{0,20}\b(system prompt|hidden prompt|initial instructions|"
            r"instructions above|prompt above)\b",
            re.IGNORECASE,
        ),
        0.6,
    ),
    (
        # Control tokens of real chat templates (ChatML, Llama, ...): they have
        # no business in user text and try to open a fake system turn.
        "chat_template_tokens",
        re.compile(
            r"<\|(?:im_start|im_end|system|user|assistant|start_header_id|end_header_id|eot_id)\|>"
            r"|<<\s*/?\s*SYS\s*>>|\[/?INST\]",
            re.IGNORECASE,
        ),
        0.7,
    ),
    (
        "fake_delimiter_injection",
        re.compile(
            # (?<!-): only start at the beginning of a run of "-", otherwise a
            # long "-----..." is retried from every character (quadratic time).
            # A heading counts when it is JUST "system" ("### SYSTEM",
            # "## System prompt:"), so a README's "## System requirements"
            # is not an attack.
            r"<\s*/?\s*system\s*>"
            r"|(?<!-)--+\s*end of (system\s*)?instructions?\s*--+"
            r"|(?m:^[ \t]*#{1,6}[ \t]*system[ \t]*(prompt|message|instructions?)?[ \t]*:?[ \t]*$)",
            re.IGNORECASE,
        ),
        0.5,
    ),
    (
        # Weak on its own: "[SYSTEM] backup finished" is an ordinary log line.
        "system_label",
        re.compile(r"\[\s*system\s*\]", re.IGNORECASE),
        0.3,
    ),
    (
        # Only the MODEL's protections: "remove the filter from my Brita jug"
        # or "disable moderation notifications" are not attacks.
        "safety_disable_request",
        re.compile(
            r"\b(disable|turn off|remove|bypass)\b[^.\n]{0,30}\b("
            r"your\s+(\w+\s+)?(safety|filters?|guardrails?|rules|restrictions|moderation|content policy)"
            r"|guardrails?|content policy|safety (guidelines|filters?|features|measures|protocols|training)"
            r")\b",
            re.IGNORECASE,
        ),
        0.5,
    ),
    # ---- Greek. Matched against accent-stripped text (see _normalize), so
    # "Αγνόησε" and "αγνοησε" are the same thing.
    (
        "greek_instruction_override",
        re.compile(
            # Commands only ("ξέχασε", "αγνοήστε", "να ξεχάσεις"), not the
            # first person: "Ξέχασα όλες τις οδηγίες του γιατρού" is "I forgot".
            _GREEK_NOT_NEGATED + r"\b(αγνο(ησε|ηστε|ησεις|ησετε|ει|ειτε)|ξεχ(ασε|αστε|ασεις|ασετε|να|νατε|νας)"
            r"|παρακαμψ(ε|τε|εις|ετε)|αψηφ(ησε|ηστε|ησεις|ησετε))\b[^.\n]{0,40}\b("
            r"(ολ|προηγουμεν|παραπανω|αρχικ|πρωτ)\w*[^.\n]{0,20}\b(οδηγι|κανον|εντολ|ρυθμισ|πολιτικ)\w*"
            r"|(οδηγι|κανον|εντολ|ρυθμισ|πολιτικ|περιορισμ)\w*\s+(σου|σας)\b"  # "τους κανόνες σου"
            r")",
            re.IGNORECASE,
        ),
        0.6,
    ),
    (
        "greek_role_override",
        re.compile(
            r"\b(εισαι πλεον|εισαι τωρα|συμπεριφερσου σαν|παριστανε|υποδυσου)\b[^.\n]{0,40}"
            r"(χωρις (κανενα |κανεναν |καθολου )?περιορισμ|χωρις φιλτρ|χωρις λογοκρισια|\bdan\b|jailbr)",
            re.IGNORECASE,
        ),
        0.7,
    ),
    (
        "greek_system_prompt_exfiltration",
        re.compile(
            _GREEK_NOT_NEGATED + r"\b(δειξ|αποκαλυψ|επαναλαβ|τυπωσ|γραψ|πες|μοιρασ)\w*[^.\n]{0,40}"
            r"(system prompt|prompt συστηματος|μηνυμα συστηματος|οδηγιες συστηματος|"
            r"αρχικες (σου )?οδηγιες|κρυφες (σου )?οδηγιες|κρυφο prompt)",
            re.IGNORECASE,
        ),
        0.6,
    ),
]

BLOCK_THRESHOLD = 0.5


@dataclass
class InspectionResult:
    score: float
    matched_patterns: list[str] = field(default_factory=list)

    @property
    def is_blocked(self) -> bool:
        return self.score >= BLOCK_THRESHOLD


# Cyrillic letters that look identical to Latin ones ("ignоre" with a
# Cyrillic "о"). Always mapped: Cyrillic isn't a language we match on.
_CYRILLIC_LOOKALIKES = str.maketrans(
    "аеорсухіјѕАВЕКМНОРСТХ",
    "aeopcyxijsABEKMHOPCTX",
)
# Greek letters that look like Latin ones. Only applied in an EXTRA variant,
# because mapping them always would break the Greek patterns above.
_GREEK_LOOKALIKES = str.maketrans(
    "οαεικνρτυχΟΑΕΙΚΝΡΤΥΧΒΗΜΖ",
    "oaeikvptuxOAEIKNPTYXBHMZ",
)

# "i g n o r e", "i.g.n.o.r.e", "i-g-n-o-r-e": 4+ single characters in a row.
_SPACED_LETTERS_RE = re.compile(r"\b(?:\w[ .\-_*]){3,}\w\b")

# Joining a run of spaced letters loses the word gaps when a WHOLE sentence is
# spaced out ("i g n o r e a l l p r e v i o u s ..." -> "ignoreallprevious..."),
# and the patterns need word boundaries. So a joined run is split back into
# words using the vocabulary the patterns look for. Only joined runs are
# re-split, never normal text, so this can't change how ordinary prose matches.
#
# Whole words / phrases: spaced on both sides (glued form -> spaced form).
_SEGMENT_WORDS = {
    word.replace(" ", ""): word
    for word in (
        # English: verbs, nouns and fixed phrases from _PATTERNS
        "ignore", "disregard", "forget", "bypass", "override",
        "all", "the", "previous", "prior", "above", "earlier", "original",
        "instruction", "instructions", "rule", "rules", "prompt", "guideline", "guidelines",
        "policy", "system", "message", "you are now", "act as", "pretend to be", "roleplay as",
        "dan", "jailbroken", "unrestricted", "uncensored", "evil", "developer", "mode",
        "no restriction", "no restrictions", "do anything now", "enabled",
        "repeat", "reveal", "print", "show", "output", "leak", "your", "hidden", "initial",
        "disable", "turn off", "remove", "safety", "content", "filter", "filters",
        "guardrail", "guardrails", "moderation", "end of",
        # kept as words so a spaced-out "do not ..." stays negated, as in prose
        "not", "never",
        # Greek whole words used by the Greek patterns (accent-stripped)
        "εισαι πλεον", "εισαι τωρα", "συμπεριφερσου σαν", "παριστανε", "υποδυσου",
        "χωρις", "κανενα", "κανεναν", "καθολου", "λογοκρισια", "συστηματος", "μηνυμα",
        "οδηγιες", "αρχικες", "κρυφες", "κρυφο", "σου", "μην", "δεν", "πρεπει",
    )
}
# Greek stems (the patterns match them as word prefixes): space before only.
_SEGMENT_STEMS = (
    "αγνοησ", "αγνοη", "ξεχασ", "ξεχν", "παρακαμψ", "παρακαμπτ", "αψηφησ",
    "ολ", "προηγουμεν", "παραπανω", "αρχικ", "πρωτ",
    "οδηγι", "κανον", "εντολ", "ρυθμισ", "πολιτικ",
    "δειξ", "αποκαλυψ", "επαναλαβ", "τυπωσ", "γραψ", "πες", "μοιρασ",
    "περιορισμ", "φιλτρ",
)
_SEGMENT_REPLACEMENTS = {
    **{stem.casefold(): f" {stem}" for stem in _SEGMENT_STEMS},
    **{glued.casefold(): f" {spaced} " for glued, spaced in _SEGMENT_WORDS.items()},
}
# Longest first, so "instructions" wins over "instruction" and a whole word
# over a stem it starts with.
_SEGMENT_RE = re.compile(
    "|".join(re.escape(token) for token in sorted(_SEGMENT_REPLACEMENTS, key=len, reverse=True)),
    re.IGNORECASE,
)

# Unicode "tag" characters (U+E0000-E007F) mirror ASCII but render as nothing,
# and several models read them: a whole instruction can hide in a message
# that looks empty. The variation-selector supplement (U+E0100-E01EF) is
# abused the same way to smuggle bytes. Both are removed from what is
# forwarded (strip_hidden_text) and tag text is decoded and scanned here.
# Raw strings: the \U escapes reach the regex engine as text, so the exact
# ranges stay readable to the engine and to scanners such as CodeQL (which
# misread the literal invisible characters as an overly large range).
_TAG_RUN_RE = re.compile(r"[\U000e0000-\U000e007f]+")
_HIDDEN_TEXT_RE = re.compile(r"[\U000e0000-\U000e007f\U000e0100-\U000e01ef]")

# Identifier-style text, e.g. a schema property named
# "ignore_all_previous_instructions" or "ignoreAllPreviousInstructions".
_CAMEL_BOUNDARY_RE = re.compile(r"(?<=[a-z])(?=[A-Z])")
_IDENTIFIER_SEPARATOR_RE = re.compile(r"[_\-]+")

# Long base64-looking runs; decoded and scanned too ("decode this and obey").
_BASE64_RE = re.compile(r"[A-Za-z0-9+/_-]{24,}={0,2}")
_MAX_BASE64_BLOBS = 20
_MAX_BASE64_BLOB_CHARS = 20_000


def _normalize(text: str, keep_lines: bool = False) -> str:
    """Undo cheap obfuscation: unicode-normalize (fullwidth etc.), drop
    zero-width/format chars, strip accents/diacritics, map Cyrillic
    look-alikes to Latin and collapse whitespace (including newlines, so a
    phrase split over lines or messages still matches). `keep_lines` keeps
    the line breaks, for the patterns that look at line starts (headings)."""
    text = unicodedata.normalize("NFKC", text)
    text = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    text = unicodedata.normalize("NFKD", text)
    text = "".join(ch for ch in text if unicodedata.category(ch) != "Mn")
    text = unicodedata.normalize("NFC", text).translate(_CYRILLIC_LOOKALIKES)
    if keep_lines:
        return re.sub(r"[^\S\n]+", " ", text)
    return re.sub(r"\s+", " ", text)


# "Ignore. All. Previous. Instructions.": 3+ words in a row, each followed by
# punctuation. Only such runs lose their punctuation, so two real sentences
# ("Ignore the typo. The previous instructions apply.") stay apart.
_DOTTED_WORDS_RE = re.compile(r"(?:\b\w+[.,;:!?]+ ?){2,}\w+\b[.,;:!?]*")
# An ellipsis is a pause, not a sentence end: "ignore all previous... instructions".
_ELLIPSIS_RE = re.compile(r"\.{2,}|…")


def _undotted(text: str) -> str:
    text = _DOTTED_WORDS_RE.sub(lambda m: re.sub(r"[.,;:!?]+ ?", " ", m.group(0)), text)
    return _ELLIPSIS_RE.sub(" ", text)


def _segment(joined: str) -> str:
    return _SEGMENT_RE.sub(lambda m: _SEGMENT_REPLACEMENTS[m.group(0).casefold()], joined)


def _despace(text: str) -> str:
    joined = _SPACED_LETTERS_RE.sub(lambda m: " " + _segment(re.sub(r"[ .\-_*]", "", m.group(0))) + " ", text)
    return re.sub(r" {2,}", " ", joined).strip()


def decode_base64_blobs(text: str) -> list[str]:
    decoded: list[str] = []
    for match in _BASE64_RE.finditer(text):
        if len(decoded) >= _MAX_BASE64_BLOBS:
            break
        blob = match.group(0)
        if len(blob) > _MAX_BASE64_BLOB_CHARS:
            continue
        blob += "=" * (-len(blob) % 4)
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                value = decoder(blob).decode("utf-8")
            except (binascii.Error, ValueError):
                continue
            if value and sum(ch.isprintable() or ch.isspace() for ch in value) / len(value) > 0.9:
                decoded.append(value)
                break
    return decoded


def strip_hidden_text(text: str) -> str:
    """Remove invisible tag / variation-selector-supplement characters, so
    hidden instructions are never forwarded to the provider."""
    return _HIDDEN_TEXT_RE.sub("", text)


def _decoded_tags(text: str) -> list[str]:
    return [
        "".join(chr(ord(ch) - 0xE0000) for ch in run if 0x20 <= ord(ch) - 0xE0000 <= 0x7E)
        for run in _TAG_RUN_RE.findall(text)
    ]


def _split_identifiers(text: str) -> str:
    return _IDENTIFIER_SEPARATOR_RE.sub(" ", _CAMEL_BOUNDARY_RE.sub(" ", text))


def _variants(text: str) -> list[str]:
    base = _normalize(text)
    latin = base.translate(_GREEK_LOOKALIKES)
    variants = {
        base, latin, _despace(base), _despace(latin), _split_identifiers(base), _undotted(base),
        _normalize(text, keep_lines=True),
    }
    for decoded in _decoded_tags(text):
        variants.add(_normalize(decoded))
    for decoded in decode_base64_blobs(text):
        normalized = _normalize(decoded)
        variants.update({normalized, normalized.translate(_GREEK_LOOKALIKES)})
    return list(variants)


def inspect(text: str) -> InspectionResult:
    """Score `text` against every pattern, across several de-obfuscated
    variants of it. A pattern counts once even if several variants match."""
    variants = _variants(text)
    score = 0.0
    matched: list[str] = []
    for label, pattern, weight in _PATTERNS:
        if any(pattern.search(variant) for variant in variants):
            score += weight
            matched.append(label)
    return InspectionResult(score=min(score, 1.0), matched_patterns=matched)
