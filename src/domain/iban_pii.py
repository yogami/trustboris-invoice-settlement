"""ISO 13616 Mod-97 IBAN validation and DIN-5008 spaced IBAN + name PII masking."""

from __future__ import annotations

import re

from src.domain.enums import ValidationStatus
from src.domain.models import PiiScreenReport

MIN_IBAN_LEN = 15
MAX_IBAN_LEN = 34
IBAN_MODULUS = 97
HEADER_SLICE = 4
ASCII_LETTER_OFFSET = 55
IBAN_PREFIX_KEEP = 4
IBAN_SUFFIX_KEEP = 4
REDACTED_IBAN_LABEL = "[REDACTED_IBAN]"
REDACTED_NAME_LABEL = "[REDACTED_NAME]"
IBAN_PATTERN = re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,4})?\b")
CONTEXTUAL_NAME_PATTERN = re.compile(
    r"(\b(?:tenant|contact|payee|recipient|for|Dr\.|Prof\.|Mr\.|Ms\.)\s+)"
    r"((?:(?:Dr\.|Prof\.)\s+)?[A-Z][a-z]{2,}\s+[A-Z][a-z]{2,})\b"
)


def _normalize_iban(raw_iban: str) -> str:
    return re.sub(r"\s+", "", raw_iban.strip().upper())


def _expand_alnum_char(ch: str) -> str:
    if ch.isdigit():
        return ch
    return str(ord(ch) - ASCII_LETTER_OFFSET)


def _is_valid_iban_shape(cleaned: str) -> bool:
    return MIN_IBAN_LEN <= len(cleaned) <= MAX_IBAN_LEN and cleaned.isalnum()


def validate_iban(raw_iban: str) -> ValidationStatus:
    """Validate IBAN length, structure, and ISO 13616 Mod-97 checksum."""
    cleaned = _normalize_iban(raw_iban)
    if not _is_valid_iban_shape(cleaned):
        return ValidationStatus.INVALID
    rearranged = cleaned[HEADER_SLICE:] + cleaned[:HEADER_SLICE]
    numeric_str = "".join(_expand_alnum_char(ch) for ch in rearranged)
    return ValidationStatus.VALID if int(numeric_str) % IBAN_MODULUS == 1 else ValidationStatus.INVALID


def mask_iban_preview(raw_iban: str) -> str:
    """Return a GDPR-minimized IBAN preview keeping only country/check and last 4 chars."""
    cleaned = _normalize_iban(raw_iban)
    if len(cleaned) <= IBAN_PREFIX_KEEP + IBAN_SUFFIX_KEEP:
        return REDACTED_IBAN_LABEL
    return f"{cleaned[:IBAN_PREFIX_KEEP]}...{cleaned[-IBAN_SUFFIX_KEEP:]}"


def mask_ibans_only(text: str) -> PiiScreenReport:
    """Mask contiguous and spaced IBAN sequences before text crosses the model boundary."""
    matches = IBAN_PATTERN.findall(text)
    sanitized = IBAN_PATTERN.sub(REDACTED_IBAN_LABEL, text)
    return PiiScreenReport(
        sanitized_text=sanitized,
        masked_iban_count=len(matches),
        masked_name_count=0,
    )


def _replace_single_name(text: str, name: str) -> tuple[str, int]:
    if not name.strip():
        return text, 0
    pattern = re.compile(re.escape(name.strip()), flags=re.IGNORECASE)
    updated, hits = pattern.subn(REDACTED_NAME_LABEL, text)
    return updated, hits


def _replace_contextual_names(text: str) -> tuple[str, int]:
    hits = len(CONTEXTUAL_NAME_PATTERN.findall(text))
    updated = CONTEXTUAL_NAME_PATTERN.sub(rf"\g<1>{REDACTED_NAME_LABEL}", text)
    return updated, hits


def mask_names_strict(text: str, known_names: tuple[str, ...]) -> PiiScreenReport:
    """Mask known and contextual personal names to mirror Boris Strict NER offline."""
    current = text
    total_hits = 0
    for name in known_names:
        current, hits = _replace_single_name(current, name)
        total_hits += hits
    current, ctx_hits = _replace_contextual_names(current)
    return PiiScreenReport(
        sanitized_text=current,
        masked_iban_count=0,
        masked_name_count=total_hits + ctx_hits,
    )


def screen_reply_strict(text: str, known_names: tuple[str, ...]) -> PiiScreenReport:
    """Mask both IBANs and personal names on model responses under Boris protection."""
    iban_screen = mask_ibans_only(text)
    name_screen = mask_names_strict(iban_screen.sanitized_text, known_names)
    return PiiScreenReport(
        sanitized_text=name_screen.sanitized_text,
        masked_iban_count=iban_screen.masked_iban_count,
        masked_name_count=name_screen.masked_name_count,
    )


def count_unmasked_ibans(text: str) -> int:
    """Count unmasked contiguous or spaced IBANs still present in text."""
    return len(IBAN_PATTERN.findall(text))


def count_unmasked_pii(text: str, known_names: tuple[str, ...]) -> int:
    """Count raw IBANs plus known and contextual personal names still in text."""
    iban_hits = count_unmasked_ibans(text)
    known_hits = sum(1 for name in known_names if name.strip() and name.strip().lower() in text.lower())
    ctx_hits = len(CONTEXTUAL_NAME_PATTERN.findall(text))
    return iban_hits + known_hits + ctx_hits
