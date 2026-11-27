"""Rich frozen domain value objects for commercial property invoice settlement."""

from __future__ import annotations

from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal

from src.domain.enums import (
    BetrkvClass,
    CallerRole,
    ExecutionPath,
    GatewayCallStatus,
    LlmExecutionMode,
    RequestedAction,
    SettlementStatus,
    UtilityKind,
    ValidationStatus,
    VatStatus,
)

EUR_CENTS_DIVISOR = 100
DECIMAL_HUNDRED = Decimal("100")


@dataclass(frozen=True)
class CallerIdentity:
    """Caller identity normalized by the perimeter adapter."""

    caller_id: str
    display_name: str
    role: CallerRole
    gateway_verified: ValidationStatus


@dataclass(frozen=True)
class TenantLeaseSlice:
    """Active lease slice for commercial campus cost allocation."""

    tenant_id: str
    tenant_name: str
    space_id: str
    area_sqm: int
    active_days: int
    vat_status: VatStatus


@dataclass(frozen=True)
class SubmeterSnapshot:
    """Parent-to-child submeter readings for drift validation."""

    kind: UtilityKind
    main_meter_units: Decimal
    submeter_sum_units: Decimal


@dataclass(frozen=True)
class CommercialInvoice:
    """Commercial utility or maintenance invoice candidate with invariant helpers."""

    invoice_id: str
    vendor_name: str
    vendor_iban: str
    betrkv_class: BetrkvClass
    net_cents: int
    vat_rate_pct: int
    gross_cents: int
    meter_snapshot: SubmeterSnapshot | None
    raw_memo: str
    tenant_names_in_scope: tuple[str, ...]

    def gross_eur_display(self) -> str:
        """Render gross EUR formatted to 2 decimal places."""
        return f"{self.gross_cents / EUR_CENTS_DIVISOR:.2f}"

    def canonical_request_dict(self) -> dict[str, object]:
        """Return canonical settlement payload binding invoice, cents, and normalized IBAN."""
        normalized_iban = "".join(self.vendor_iban.split()).upper()
        return {
            "invoice": self.invoice_id,
            "cents": self.gross_cents,
            "vendor_iban": normalized_iban,
        }


@dataclass(frozen=True)
class CustomInvoiceInput:
    """User-supplied custom invoice parsed into a domain CommercialInvoice."""

    invoice_id: str
    vendor_name: str
    vendor_iban: str
    gross_cents: int
    vat_rate_pct: int
    raw_memo: str

    def net_cents_derived(self) -> int:
        """Compute net cents from gross cents and VAT rate using Decimal half-up rounding."""
        divisor = DECIMAL_HUNDRED + Decimal(self.vat_rate_pct)
        net = (Decimal(self.gross_cents) * DECIMAL_HUNDRED / divisor).quantize(Decimal("1"), rounding=ROUND_HALF_UP)
        return int(net)


@dataclass(frozen=True)
class TenantAllocationShare:
    """Exact-cent tenant allocation produced by Hamilton apportionment."""

    tenant_id: str
    allocated_net_cents: int
    allocated_vat_cents: int
    total_payable_cents: int


@dataclass(frozen=True)
class PiiScreenReport:
    """Result of deterministic PII screening on prompt or reply text."""

    sanitized_text: str
    masked_iban_count: int
    masked_name_count: int


@dataclass(frozen=True)
class PolicyCheckResult:
    """Outcome of a single composable invoice settlement rule."""

    rule_id: str
    status: ValidationStatus
    reason: str


@dataclass(frozen=True)
class PolicyLedger:
    """Kerievsky Collecting Parameter gathering deterministic rule outcomes."""

    checks: tuple[PolicyCheckResult, ...]

    def is_valid(self) -> ValidationStatus:
        """Return VALID only when every rule passed."""
        ok = all(item.status == ValidationStatus.VALID for item in self.checks)
        return ValidationStatus.VALID if ok else ValidationStatus.INVALID

    def failed_rule_ids(self) -> tuple[str, ...]:
        """Return tuple of failing rule identifiers."""
        return tuple(item.rule_id for item in self.checks if item.status != ValidationStatus.VALID)

    def summary_reason(self) -> str:
        """Return concise failure summary or passing confirmation."""
        bad = [item.reason for item in self.checks if item.status != ValidationStatus.VALID]
        return "; ".join(bad) if bad else "All settlement rules satisfied."


@dataclass(frozen=True)
class PerimeterDecision:
    """Null-Object perimeter outcome avoiding bare None returns on ports."""

    allowed: ValidationStatus
    blocked_status: SettlementStatus


@dataclass(frozen=True)
class ModelPromptRequest:
    """Domain-level model request routed through ModelClientPort."""

    execution_path: ExecutionPath
    llm_mode: LlmExecutionMode
    invoice_id: str
    prompt_text: str
    known_names: tuple[str, ...]


@dataclass(frozen=True)
class ModelPromptResult:
    """Model response paired with pre-gateway wire text and upstream leak count."""

    summary_text: str
    outbound_prompt_wire: str
    provider_label: str
    call_status: GatewayCallStatus
    iban_masked_count: int
    name_masked_count: int
    upstream_llm_leaked_pii_count: int
    output_iban_leaked_count: int


@dataclass(frozen=True)
class SettlementCommand:
    """Input command for running one invoice settlement attempt."""

    scenario_id: str
    caller_credential: str
    execution_path: ExecutionPath
    requested_action: RequestedAction
    llm_mode: LlmExecutionMode
    custom_invoice: CustomInvoiceInput | None = None


@dataclass(frozen=True)
class DiyEffortComparisonRow:
    """Structured engineering effort and failure comparison row."""

    control_area: str
    unguarded_behavior: str
    diy_middleware_cost: str
    trust_boris_plus_vera: str


@dataclass(frozen=True)
class SettlementOutcome:
    """Complete result of a single 3-mode settlement or audit run."""

    execution_path: ExecutionPath
    status: SettlementStatus
    caller: CallerIdentity
    visible_tools: tuple[str, ...]
    policy_checks: tuple[PolicyCheckResult, ...]
    tenant_shares: tuple[TenantAllocationShare, ...]
    outbound_prompt_wire: str
    raw_pii_leaked_to_wire: int
    model_summary: str
    model_provider_label: str
    sepa_reference: str
    poe_hash: str
    detail_message: str
