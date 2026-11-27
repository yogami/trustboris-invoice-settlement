"""Frozen domain value objects for commercial property invoice settlement."""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal

from src.domain.enums import (
    BetrkvClass,
    CallerRole,
    ExecutionPath,
    LlmExecutionMode,
    RequestedAction,
    SettlementStatus,
    UtilityKind,
    ValidationStatus,
    VatStatus,
)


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
    """Commercial utility or maintenance invoice candidate for settlement."""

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


@dataclass(frozen=True)
class TenantAllocationShare:
    """Exact-cent tenant allocation produced by Hamilton apportionment."""

    tenant_id: str
    allocated_net_cents: int
    allocated_vat_cents: int
    total_payable_cents: int


@dataclass(frozen=True)
class PiiScreenReport:
    """Result of deterministic PII screening on prompt or memo text."""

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
class ModelPromptRequest:
    """Domain-level model request routed through ModelClientPort."""

    execution_path: ExecutionPath
    llm_mode: LlmExecutionMode
    invoice_id: str
    prompt_text: str
    known_names: tuple[str, ...]


@dataclass(frozen=True)
class ModelPromptResult:
    """Model response paired with the exact wire prompt transmitted."""

    summary_text: str
    outbound_prompt_wire: str
    provider_label: str
    iban_masked_count: int
    name_masked_count: int
    output_iban_leaked_count: int


@dataclass(frozen=True)
class SettlementCommand:
    """Input command for running one invoice settlement attempt."""

    scenario_id: str
    caller_credential: str
    execution_path: ExecutionPath
    requested_action: RequestedAction
    llm_mode: LlmExecutionMode


@dataclass(frozen=True)
class DiyEffortComparisonRow:
    """Structured engineering effort and failure comparison row."""

    control_area: str
    unguarded_behavior: str
    diy_middleware_cost: str
    trust_boris_plus_vera: str


@dataclass(frozen=True)
class SettlementOutcome:
    """Complete result of a single settlement or audit run."""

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
