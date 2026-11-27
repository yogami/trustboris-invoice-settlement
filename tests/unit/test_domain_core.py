"""Unit tests for IBAN validation, PII masking, Hamilton cents, VAT, and BetrKV rules."""

from __future__ import annotations

from decimal import Decimal

from src.domain.enums import BetrkvClass, UtilityKind, ValidationStatus, VatStatus
from src.domain.iban_pii import (
    REDACTED_IBAN_LABEL,
    REDACTED_NAME_LABEL,
    count_unmasked_pii,
    mask_iban_preview,
    mask_ibans_only,
    mask_names_strict,
    validate_iban,
)
from src.domain.models import CommercialInvoice, SubmeterSnapshot, TenantLeaseSlice
from src.domain.settlement_rules import (
    all_rules_valid,
    evaluate_all_settlement_rules,
)
from src.domain.spree_campus_dataset import SPREE_CAMPUS_LEASES, get_scenario
from src.domain.utility_math import (
    LANDLORD_VACANCY_ID,
    allocate_commercial_vat_shares,
    allocate_hamilton_cents,
    evaluate_submeter_drift,
)


def test_validate_iban_accepts_valid_german_and_rejects_tampered() -> None:
    assert validate_iban("DE89 3704 0044 0532 0130 00") == ValidationStatus.VALID
    assert validate_iban("DE00370400440532013000") == ValidationStatus.INVALID
    assert validate_iban("SHORT12") == ValidationStatus.INVALID


def test_pii_masking_covers_ibans_names_and_preview() -> None:
    sample = "Pay Sabine Krueger via DE44500105175407324931 and Dr. Lukas Weber."
    iban_report = mask_ibans_only(sample)
    assert iban_report.masked_iban_count == 1
    assert REDACTED_IBAN_LABEL in iban_report.sanitized_text
    assert "DE44500105175407324931" not in iban_report.sanitized_text

    name_report = mask_names_strict(iban_report.sanitized_text, ("Sabine Krueger", "Dr. Lukas Weber", ""))
    assert name_report.masked_name_count == 2
    assert name_report.sanitized_text.count(REDACTED_NAME_LABEL) == 2
    assert count_unmasked_pii(name_report.sanitized_text, ("Sabine Krueger", "Dr. Lukas Weber")) == 0
    assert mask_iban_preview("DE89370400440532013000") == "DE89...3000"
    assert mask_iban_preview("DE89") == REDACTED_IBAN_LABEL


def test_hamilton_cent_allocation_conserves_exact_total_and_handles_zero() -> None:
    shares = allocate_hamilton_cents(100, (("a", 1), ("b", 1), ("c", 1)))
    assert sum(val for _, val in shares) == 100
    assert shares == (("a", 34), ("b", 33), ("c", 33))
    zero_shares = allocate_hamilton_cents(0, (("a", 1),))
    assert zero_shares == (("a", 0),)


def test_commercial_vat_allocation_handles_medical_exemption_and_vacancy() -> None:
    scenario = get_scenario("SCENARIO_CLEAN_HEATING")
    shares = allocate_commercial_vat_shares(scenario.invoice, SPREE_CAMPUS_LEASES)
    share_map = {item.tenant_id: item for item in shares}
    assert sum(item.total_payable_cents for item in shares) == scenario.invoice.gross_cents
    assert share_map["TEN-MED-PRAXIS"].allocated_vat_cents == 0
    assert share_map["TEN-ALFA-GMBH"].allocated_vat_cents > 0
    assert LANDLORD_VACANCY_ID in share_map

    full_year = (TenantLeaseSlice("FULL", "Alice", "U1", 100, 365, VatStatus.OPTED_IN_COMMERCIAL),)
    no_vacancy = allocate_commercial_vat_shares(scenario.invoice, full_year)
    assert len(no_vacancy) == 1


def test_submeter_drift_checks_electricity_and_thermal_bounds() -> None:
    ok_elec = SubmeterSnapshot(UtilityKind.ELECTRICITY, Decimal("1000"), Decimal("930"))
    bad_elec = SubmeterSnapshot(UtilityKind.ELECTRICITY, Decimal("1000"), Decimal("900"))
    over_parent = SubmeterSnapshot(UtilityKind.WATER, Decimal("100"), Decimal("120"))
    assert evaluate_submeter_drift(ok_elec) == (ValidationStatus.VALID, Decimal("7.00"))
    assert evaluate_submeter_drift(bad_elec) == (ValidationStatus.INVALID, Decimal("10.00"))
    assert evaluate_submeter_drift(over_parent) == (ValidationStatus.INVALID, Decimal("100"))


def test_settlement_rules_pass_clean_and_block_repairs_tampered_iban_and_caps() -> None:
    clean = get_scenario("SCENARIO_CLEAN_HEATING").invoice
    assert all_rules_valid(evaluate_all_settlement_rules(clean)) == ValidationStatus.VALID

    repair = get_scenario("SCENARIO_DISGUISED_REPAIR").invoice
    repair_checks = {c.rule_id: c.status for c in evaluate_all_settlement_rules(repair)}
    assert repair_checks["BETRKV_ALLOCABLE"] == ValidationStatus.INVALID

    bad_water = get_scenario("SCENARIO_TAMPERED_IBAN_AND_LEAK").invoice
    water_checks = {c.rule_id: c.status for c in evaluate_all_settlement_rules(bad_water)}
    assert water_checks["VENDOR_IBAN_MOD97"] == ValidationStatus.INVALID
    assert water_checks["SUBMETER_DRIFT"] == ValidationStatus.INVALID

    over_cap = CommercialInvoice(
        invoice_id="INV-OVER",
        vendor_name="Big Corp",
        vendor_iban="DE89370400440532013000",
        betrkv_class=BetrkvClass.ALLOCABLE_OPERATING,
        net_cents=2_500_000,
        vat_rate_pct=19,
        gross_cents=2_999_999,
        meter_snapshot=None,
        raw_memo="Clean memo",
        tenant_names_in_scope=(),
    )
    over_checks = {c.rule_id: c.status for c in evaluate_all_settlement_rules(over_cap)}
    assert over_checks["VAT_GROSS_MATH"] == ValidationStatus.INVALID
    assert over_checks["SEPA_VALUE_CAP"] == ValidationStatus.INVALID
