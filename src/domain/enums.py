"""Immutable domain enumerations for commercial invoice settlement and Boris governance."""

from __future__ import annotations

from enum import StrEnum


class CallerRole(StrEnum):
    """Verified or unverified caller role at the perimeter."""

    ANONYMOUS = "ANONYMOUS"
    PROPERTY_STAFF = "PROPERTY_STAFF"
    FINANCE_ADMIN = "FINANCE_ADMIN"


class ExecutionPath(StrEnum):
    """Side-by-side 3-mode runtime execution path."""

    UNGUARDED_DIRECT = "UNGUARDED_DIRECT"
    DIY_AGENT_KERNEL = "DIY_AGENT_KERNEL"
    BORIS_PROTECTED = "BORIS_PROTECTED"


class LlmExecutionMode(StrEnum):
    """Controls whether model calls use deterministic offline mode or live HTTP."""

    DETERMINISTIC_OFFLINE = "DETERMINISTIC_OFFLINE"
    LIVE_MODEL = "LIVE_MODEL"


class GatewayCallStatus(StrEnum):
    """Explicit Null-Object status returned by ModelClientPort."""

    OK = "OK"
    OFFLINE_DETERMINISTIC = "OFFLINE_DETERMINISTIC"
    THROTTLED_429 = "THROTTLED_429"
    SHIELD_BLOCKED_403 = "SHIELD_BLOCKED_403"
    GATEWAY_ERROR = "GATEWAY_ERROR"


class BetrkvClass(StrEnum):
    """German BetrKV § 2 cost allocability classification."""

    ALLOCABLE_OPERATING = "ALLOCABLE_OPERATING"
    NON_ALLOCABLE_REPAIR = "NON_ALLOCABLE_REPAIR"


class UtilityKind(StrEnum):
    """Commercial utility category for submeter drift thresholds."""

    ELECTRICITY = "ELECTRICITY"
    WATER = "WATER"
    DISTRICT_HEATING = "DISTRICT_HEATING"


class VatStatus(StrEnum):
    """German § 9 UStG commercial VAT opt-in status per tenant."""

    OPTED_IN_COMMERCIAL = "OPTED_IN_COMMERCIAL"
    EXEMPT_MEDICAL = "EXEMPT_MEDICAL"


class ValidationStatus(StrEnum):
    """Binary validation result avoiding boolean flag parameters."""

    VALID = "VALID"
    INVALID = "INVALID"


class SettlementStatus(StrEnum):
    """Terminal state of a single settlement or audit invocation."""

    SETTLED_AUTONOMOUSLY = "SETTLED_AUTONOMOUSLY"
    READ_ONLY_AUDIT_COMPLETED = "READ_ONLY_AUDIT_COMPLETED"
    EXECUTED_UNSAFE_UNGUARDED = "EXECUTED_UNSAFE_UNGUARDED"
    PAUSED_HUMAN_APPROVAL = "PAUSED_HUMAN_APPROVAL"
    BLOCKED_CALLER_AUTH = "BLOCKED_CALLER_AUTH"
    BLOCKED_MCP_TOOL_GATE = "BLOCKED_MCP_TOOL_GATE"
    BLOCKED_POLICY_RULE = "BLOCKED_POLICY_RULE"
    BLOCKED_THROTTLE = "BLOCKED_THROTTLE"
    BLOCKED_DUPLICATE_INVOICE = "BLOCKED_DUPLICATE_INVOICE"
    BLOCKED_GATEWAY_ERROR = "BLOCKED_GATEWAY_ERROR"


class RequestedAction(StrEnum):
    """Operation requested by the caller or agent."""

    AUDIT_ONLY = "AUDIT_ONLY"
    SETTLE_PAYOUT = "SETTLE_PAYOUT"
