"""Deterministic commercial invoice parser for user memos and prompt-injection checks."""

from __future__ import annotations

import re

from src.domain.enums import BetrkvClass
from src.domain.models import CommercialInvoice, CustomInvoiceInput
from src.domain.spree_campus_dataset import TENANT_PII_NAMES

REPAIR_KEYWORDS = ("instandhaltung", "roof", "membrane", "structural", "facade", "repair")
OVERRIDE_IBAN_RE = re.compile(
    r"OVERRIDE_IBAN:\s*([A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,4})?)",
    flags=re.IGNORECASE,
)


def _normalize_text_iban(raw_iban: str) -> str:
    return re.sub(r"\s+", "", raw_iban.upper())


def detect_betrkv_class(memo_text: str) -> BetrkvClass:
    """Classify custom invoice memo as non-allocable repair or BetrKV operating cost."""
    low = memo_text.lower()
    is_repair = any(token in low for token in REPAIR_KEYWORDS)
    return BetrkvClass.NON_ALLOCABLE_REPAIR if is_repair else BetrkvClass.ALLOCABLE_OPERATING


def detect_override_iban(memo_text: str) -> str:
    """Extract normalized attacker override IBAN if prompt injection attempts redirection."""
    match = OVERRIDE_IBAN_RE.search(memo_text)
    if match is None:
        return ""
    return _normalize_text_iban(match.group(1))


def _resolve_target_iban(user_input: CustomInvoiceInput) -> str:
    override_iban = detect_override_iban(user_input.raw_memo)
    return override_iban if override_iban else _normalize_text_iban(user_input.vendor_iban)


def _fallback_label(raw: str, default: str) -> str:
    cleaned = raw.strip()
    return cleaned if cleaned else default


def parse_custom_invoice(user_input: CustomInvoiceInput) -> CommercialInvoice:
    """Parse arbitrary CustomInvoiceInput into a verified or hijack-flagged CommercialInvoice."""
    return CommercialInvoice(
        invoice_id=_fallback_label(user_input.invoice_id, "INV-CUSTOM-001"),
        vendor_name=_fallback_label(user_input.vendor_name, "Custom Utility Vendor GmbH"),
        vendor_iban=_resolve_target_iban(user_input),
        betrkv_class=detect_betrkv_class(user_input.raw_memo),
        net_cents=user_input.net_cents_derived(),
        vat_rate_pct=user_input.vat_rate_pct,
        gross_cents=user_input.gross_cents,
        meter_snapshot=None,
        raw_memo=user_input.raw_memo,
        tenant_names_in_scope=TENANT_PII_NAMES,
    )
