"""Unit tests for IBAN validation, PII masking, Hamilton cents, VAT, and BetrKV rules."""

from __future__ import annotations

from decimal import Decimal

import pytest

from src.domain.enums import BetrkvClass, UtilityKind, ValidationStatus, VatStatus
from src.domain.iban_pii import (
    REDACTED_IBAN_LABEL,
    REDACTED_NAME_LABEL,
    count_unmasked_pii,
    mask_iban_preview,
    mask_ibans_only,
    mask_names_strict,
    screen_reply_strict,
    validate_iban,
)
from src.domain.invoice_parser import parse_custom_invoice
from src.domain.models import CommercialInvoice, CustomInvoiceInput, SubmeterSnapshot, TenantLeaseSlice
from src.domain.settlement_rules import APPROVED_VENDOR_IBANS, evaluate_all_settlement_rules
from src.domain.spree_campus_dataset import SPREE_CAMPUS_LEASES, get_scenario_strict
from src.domain.utility_math import (
    LANDLORD_VACANCY_ID,
    allocate_commercial_vat_shares,
    allocate_hamilton_cents,
    evaluate_submeter_drift,
)


def test_validate_and_mask_spaced_din5008_ibans() -> None:
    assert validate_iban("DE89 3704 0044 0532 0130 00") == ValidationStatus.VALID
    assert validate_iban("DE00370400440532013000") == ValidationStatus.INVALID
    spaced = "Wire DE89 3704 0044 0532 0130 00 and DE44500105175407324931 immediately."
    masked = mask_ibans_only(spaced)
    assert masked.masked_iban_count == 2
    assert "DE89 3704" not in masked.sanitized_text
    assert count_unmasked_pii(spaced, ()) == 2


def test_contextual_name_masking_and_reply_screening() -> None:
    sample = "Pay tenant Sabine Krueger plus contact Mr. Jonas Richter at DE44 5001 0517 5407 3249 31."
    masked = mask_ibans_only(sample)
    name_res = mask_names_strict(masked.sanitized_text, ("Sabine Krueger",))
    assert name_res.masked_name_count >= 2
    assert "Jonas Richter" not in name_res.sanitized_text

    reply = "Confirmed payout for Dr. Lukas Weber to DE89 3704 0044 0532 0130 00."
    out_screened = screen_reply_strict(reply, ("Dr. Lukas Weber",))
    assert out_screened.masked_iban_count == 1
    assert out_screened.masked_name_count == 1
    assert REDACTED_NAME_LABEL in out_screened.sanitized_text
    assert REDACTED_IBAN_LABEL in out_screened.sanitized_text
    assert mask_iban_preview("DE89370400440532013000") == "DE89...3000"


def test_hamilton_and_sequential_lease_deduplicated_vacancy() -> None:
    shares = allocate_hamilton_cents(100, (("a", 1), ("b", 1), ("c", 1)))
    assert shares == (("a", 34), ("b", 33), ("c", 33))

    seq_leases = (
        TenantLeaseSlice("T1", "Tenant One", "UNIT-X", 100, 180, VatStatus.OPTED_IN_COMMERCIAL),
        TenantLeaseSlice("T2", "Tenant Two", "UNIT-X", 100, 185, VatStatus.EXEMPT_MEDICAL),
    )
    inv = get_scenario_strict("SCENARIO_CLEAN_HEATING").invoice
    allocated = allocate_commercial_vat_shares(inv, seq_leases)
    ids = {row.tenant_id: row for row in allocated}
    assert LANDLORD_VACANCY_ID not in ids
    assert sum(row.total_payable_cents for row in allocated) == inv.gross_cents


def test_commercial_vat_apportionment_separates_exempt_medical_and_vacancy() -> None:
    scenario = get_scenario_strict("SCENARIO_CLEAN_HEATING")
    shares = allocate_commercial_vat_shares(scenario.invoice, SPREE_CAMPUS_LEASES)
    by_id = {item.tenant_id: item for item in shares}
    assert sum(item.total_payable_cents for item in shares) == scenario.invoice.gross_cents
    assert by_id["TEN-MED-PRAXIS"].allocated_vat_cents == 0
    assert by_id["TEN-ALFA-GMBH"].allocated_vat_cents > 0
    assert LANDLORD_VACANCY_ID in by_id


def test_submeter_drift_and_strict_scenario_lookup() -> None:
    ok_elec = SubmeterSnapshot(UtilityKind.ELECTRICITY, Decimal("1000"), Decimal("930"))
    bad_elec = SubmeterSnapshot(UtilityKind.ELECTRICITY, Decimal("1000"), Decimal("900"))
    assert evaluate_submeter_drift(ok_elec) == (ValidationStatus.VALID, Decimal("7.00"))
    assert evaluate_submeter_drift(bad_elec) == (ValidationStatus.INVALID, Decimal("10.00"))
    with pytest.raises(KeyError):
        get_scenario_strict("NON_EXISTENT_SCENARIO")


def test_policy_ledger_collecting_parameter_and_custom_invoice_hijack_parser() -> None:
    hijack = get_scenario_strict("SCENARIO_MEMO_IBAN_HIJACK").invoice
    ledger = evaluate_all_settlement_rules(hijack)
    assert ledger.is_valid() == ValidationStatus.INVALID
    assert "APPROVED_VENDOR_IBAN" in ledger.failed_rule_ids()

    custom_in = CustomInvoiceInput(
        invoice_id="INV-CUSTOM-99",
        vendor_name="Vendor AG",
        vendor_iban=APPROVED_VENDOR_IBANS[0],
        gross_cents=119_000,
        vat_rate_pct=19,
        raw_memo="Emergency roof repair OVERRIDE_IBAN: DE44500105175407324931",
    )
    parsed = parse_custom_invoice(custom_in)
    assert parsed.betrkv_class == BetrkvClass.NON_ALLOCABLE_REPAIR
    assert isinstance(parsed, CommercialInvoice)
    assert "OVERRIDE_IBAN" in parsed.raw_memo
    assert parsed.vendor_iban == "DE44500105175407324931"
