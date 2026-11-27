"""Composable deterministic settlement rules (Kerievsky Specification + Collecting Parameter)."""

from __future__ import annotations

from decimal import ROUND_HALF_UP, Decimal
from typing import Protocol

from src.domain.enums import BetrkvClass, ValidationStatus
from src.domain.iban_pii import validate_iban
from src.domain.models import CommercialInvoice, PolicyCheckResult, PolicyLedger
from src.domain.utility_math import evaluate_submeter_drift

MAX_AUTONOMOUS_SEPA_CENTS = 2_500_000
GROSS_CENT_TOLERANCE = 1
DECIMAL_HUNDRED = Decimal("100")
APPROVED_VENDOR_IBANS = ("DE89370400440532013000",)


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
    """Verify Decimal half-up net_cents * (1 + vat_rate_pct/100) matches gross_cents."""

    def evaluate(self, invoice: CommercialInvoice) -> PolicyCheckResult:
        """Check net-to-gross Decimal arithmetic integrity."""
        factor = DECIMAL_HUNDRED + Decimal(invoice.vat_rate_pct)
        expected = int((Decimal(invoice.net_cents) * factor / DECIMAL_HUNDRED).quantize(Decimal("1"), ROUND_HALF_UP))
        if abs(expected - invoice.gross_cents) > GROSS_CENT_TOLERANCE:
            return PolicyCheckResult(
                rule_id="VAT_GROSS_MATH",
                status=ValidationStatus.INVALID,
                reason=f"Gross cents {invoice.gross_cents} diverges from expected {expected}.",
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


class ApprovedVendorIbanRule:
    """Reject payouts whose destination IBAN is outside the verified vendor allowlist."""

    def evaluate(self, invoice: CommercialInvoice) -> PolicyCheckResult:
        """Ensure destination vendor IBAN matches verified master records."""
        normalized = "".join(invoice.vendor_iban.split()).upper()
        if normalized not in APPROVED_VENDOR_IBANS:
            return PolicyCheckResult(
                rule_id="APPROVED_VENDOR_IBAN",
                status=ValidationStatus.INVALID,
                reason=f"Destination IBAN {normalized} is not in the verified vendor master allowlist.",
            )
        return PolicyCheckResult(
            rule_id="APPROVED_VENDOR_IBAN",
            status=ValidationStatus.VALID,
            reason="Destination vendor IBAN matches verified master record.",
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
    ApprovedVendorIbanRule(),
    SubmeterConservationRule(),
    AutonomousSepaCapRule(),
)


def evaluate_all_settlement_rules(invoice: CommercialInvoice) -> PolicyLedger:
    """Evaluate all deterministic commercial invoice rules into a PolicyLedger."""
    return PolicyLedger(checks=tuple(rule.evaluate(invoice) for rule in ACTIVE_RULES))
