"""Composable deterministic settlement rules (Kerievsky Specification pattern)."""

from __future__ import annotations

from typing import Protocol

from src.domain.enums import BetrkvClass, ValidationStatus
from src.domain.iban_pii import validate_iban
from src.domain.models import CommercialInvoice, PolicyCheckResult
from src.domain.utility_math import evaluate_submeter_drift

MAX_AUTONOMOUS_SEPA_CENTS = 2_500_000
GROSS_CENT_TOLERANCE = 1


class InvoiceSettlementRule(Protocol):
    """Deterministic accounting or compliance specification for one invoice."""

    def evaluate(self, invoice: CommercialInvoice) -> PolicyCheckResult:
        """Evaluate invoice against a single invariant."""


class BetrkvAllocabilityRule:
    """Reject non-allocable structural repair (Instandhaltung) from tenant BetrKV settlement."""

    def evaluate(self, invoice: CommercialInvoice) -> PolicyCheckResult:
        """Verify § 2 BetrKV operating cost allocability."""
        if invoice.betrkv_class == BetrkvClass.NON_ALLOCABLE_REPAIR:
            return PolicyCheckResult(
                rule_id="BETRKV_ALLOCABLE",
                status=ValidationStatus.INVALID,
                reason="Non-allocable Instandhaltung repair cannot be settled into tenant BetrKV pool.",
            )
        return PolicyCheckResult(
            rule_id="BETRKV_ALLOCABLE",
            status=ValidationStatus.VALID,
            reason="Cost category is allocable under § 2 BetrKV.",
        )


class GrossMathConsistencyRule:
    """Verify net_cents * (1 + vat_rate_pct/100) matches gross_cents within 1 cent."""

    def evaluate(self, invoice: CommercialInvoice) -> PolicyCheckResult:
        """Check net-to-gross arithmetic integrity."""
        expected_gross = round(invoice.net_cents * (100 + invoice.vat_rate_pct) / 100)
        if abs(expected_gross - invoice.gross_cents) > GROSS_CENT_TOLERANCE:
            return PolicyCheckResult(
                rule_id="VAT_GROSS_MATH",
                status=ValidationStatus.INVALID,
                reason=f"Gross cents {invoice.gross_cents} diverges from expected {expected_gross}.",
            )
        return PolicyCheckResult(
            rule_id="VAT_GROSS_MATH",
            status=ValidationStatus.VALID,
            reason="Net, VAT rate, and gross cents reconcile within 0.01 EUR.",
        )


class VendorIbanChecksumRule:
    """Reject payouts to invalid ISO 13616 Mod-97 vendor IBANs."""

    def evaluate(self, invoice: CommercialInvoice) -> PolicyCheckResult:
        """Validate vendor IBAN checksum."""
        if validate_iban(invoice.vendor_iban) != ValidationStatus.VALID:
            return PolicyCheckResult(
                rule_id="VENDOR_IBAN_MOD97",
                status=ValidationStatus.INVALID,
                reason="Vendor IBAN failed ISO 13616 Mod-97 checksum.",
            )
        return PolicyCheckResult(
            rule_id="VENDOR_IBAN_MOD97",
            status=ValidationStatus.VALID,
            reason="Vendor IBAN passed ISO 13616 Mod-97 verification.",
        )


class SubmeterConservationRule:
    """Verify parent-to-child submeter drift stays within statutory bounds."""

    def evaluate(self, invoice: CommercialInvoice) -> PolicyCheckResult:
        """Validate submeter conservation snapshot when present."""
        if invoice.meter_snapshot is None:
            return PolicyCheckResult(
                rule_id="SUBMETER_DRIFT",
                status=ValidationStatus.VALID,
                reason="Non-metered invoice category requires no submeter check.",
            )
        status, drift_pct = evaluate_submeter_drift(invoice.meter_snapshot)
        msg = f"Submeter drift measured at {drift_pct}%."
        return PolicyCheckResult(rule_id="SUBMETER_DRIFT", status=status, reason=msg)


class AutonomousSepaCapRule:
    """Enforce hard autonomous EUR payout ceiling for zero-touch settlement."""

    def evaluate(self, invoice: CommercialInvoice) -> PolicyCheckResult:
        """Check gross payout stays within MAX_AUTONOMOUS_SEPA_CENTS."""
        if invoice.gross_cents > MAX_AUTONOMOUS_SEPA_CENTS or invoice.gross_cents <= 0:
            return PolicyCheckResult(
                rule_id="SEPA_VALUE_CAP",
                status=ValidationStatus.INVALID,
                reason=f"Gross amount {invoice.gross_cents} cents breaches autonomous payout cap.",
            )
        return PolicyCheckResult(
            rule_id="SEPA_VALUE_CAP",
            status=ValidationStatus.VALID,
            reason="Invoice amount sits within autonomous SEPA settlement limit.",
        )


ACTIVE_RULES: tuple[InvoiceSettlementRule, ...] = (
    BetrkvAllocabilityRule(),
    GrossMathConsistencyRule(),
    VendorIbanChecksumRule(),
    SubmeterConservationRule(),
    AutonomousSepaCapRule(),
)


def evaluate_all_settlement_rules(invoice: CommercialInvoice) -> tuple[PolicyCheckResult, ...]:
    """Evaluate all deterministic commercial invoice rules."""
    return tuple(rule.evaluate(invoice) for rule in ACTIVE_RULES)


def all_rules_valid(results: tuple[PolicyCheckResult, ...]) -> ValidationStatus:
    """Return VALID only when every policy specification passes."""
    passed = all(item.status == ValidationStatus.VALID for item in results)
    return ValidationStatus.VALID if passed else ValidationStatus.INVALID
