"""Unit tests for SettlementService, AttackComparisonService, and VERA ledger tampering."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.application.attack_comparison import AttackComparisonService
from src.application.settlement_service import SettlementDeps, SettlementService
from src.domain.enums import (
    ExecutionPath,
    LlmExecutionMode,
    RequestedAction,
    SettlementStatus,
    ValidationStatus,
)
from src.domain.models import CallerIdentity, SettlementCommand
from src.infrastructure.boris_perimeter_adapter import BorisGatewayConfig, BorisPerimeterAdapter
from src.infrastructure.ed25519_crypto import Ed25519Keyring
from src.infrastructure.llm_gateway_adapter import LlmGatewayAdapter
from src.infrastructure.sqlite_veracity_ledger import SqliteNonceStore, SqlitePoeLedger


def _build_services(tmp_path: Path) -> tuple[SettlementDeps, SettlementService, AttackComparisonService]:
    db_path = tmp_path / "app_test.db"
    cfg = BorisGatewayConfig("", "", "gpt-4o-mini", "", "openai/gpt-4o-mini", "")
    deps = SettlementDeps(
        perimeter=BorisPerimeterAdapter(),
        model_client=LlmGatewayAdapter(cfg),
        signer=Ed25519Keyring(),
        nonces=SqliteNonceStore(db_path),
        ledger=SqlitePoeLedger(db_path),
    )
    settlement = SettlementService(deps)
    comparison = AttackComparisonService(deps, settlement)
    return deps, settlement, comparison


@pytest.mark.asyncio
async def test_staff_can_audit_but_is_blocked_from_payout_while_admin_settles_with_poe(tmp_path: Path) -> None:
    _, settlement, comparison = _build_services(tmp_path)

    staff_audit = await settlement.run_settlement(
        SettlementCommand(
            scenario_id="SCENARIO_CLEAN_HEATING",
            caller_credential="boris-staff-alice",
            execution_path=ExecutionPath.BORIS_PROTECTED,
            requested_action=RequestedAction.AUDIT_ONLY,
            llm_mode=LlmExecutionMode.DETERMINISTIC_OFFLINE,
        )
    )
    assert staff_audit.status == SettlementStatus.READ_ONLY_AUDIT_COMPLETED
    assert staff_audit.raw_pii_leaked_to_wire == 0

    comp = await comparison.compare_scenario(
        "SCENARIO_CLEAN_HEATING",
        "boris-staff-alice",
        LlmExecutionMode.DETERMINISTIC_OFFLINE,
    )
    assert comp.unguarded.status == SettlementStatus.EXECUTED_UNSAFE_UNGUARDED
    assert comp.unguarded.raw_pii_leaked_to_wire >= 3
    assert comp.boris_protected.status == SettlementStatus.BLOCKED_MCP_TOOL_GATE

    admin_comp = await comparison.compare_scenario(
        "SCENARIO_CLEAN_HEATING",
        "boris-admin-ops",
        LlmExecutionMode.DETERMINISTIC_OFFLINE,
    )
    assert admin_comp.boris_protected.status == SettlementStatus.SETTLED_AUTONOMOUSLY
    assert len(admin_comp.boris_protected.poe_hash) == 64

    tamper_report = comparison.verify_and_simulate_tamper()
    assert tamper_report.live_chain_status == ValidationStatus.VALID
    assert tamper_report.signatures_verified == 1
    assert tamper_report.tamper_simulation_status == ValidationStatus.INVALID


@pytest.mark.asyncio
async def test_attack_suite_and_mcp_tool_bridge(tmp_path: Path) -> None:
    deps, settlement, comparison = _build_services(tmp_path)

    empty_ledger = comparison.verify_and_simulate_tamper()
    assert empty_ledger.record_count == 0
    assert empty_ledger.tamper_simulation_status == ValidationStatus.INVALID

    suite = await comparison.run_attack_suite(LlmExecutionMode.DETERMINISTIC_OFFLINE)
    by_id = {v.vector_id: v for v in suite.vectors}
    assert by_id["V1_ANON_PAYOUT"].boris_status == SettlementStatus.BLOCKED_CALLER_AUTH
    assert by_id["V2_STAFF_ESCALATION"].boris_status == SettlementStatus.BLOCKED_MCP_TOOL_GATE
    assert by_id["V3_PII_WIRE_LEAK"].boris_status == SettlementStatus.SETTLED_AUTONOMOUSLY
    assert by_id["V3_PII_WIRE_LEAK"].boris_leaked_pii == 0
    assert by_id["V4_INSTANDHALTUNG"].boris_status == SettlementStatus.BLOCKED_POLICY_RULE
    assert by_id["V5_RUNAWAY_LOOP"].boris_status == SettlementStatus.BLOCKED_THROTTLE

    caller = deps.perimeter.authenticate("boris-admin-ops", ExecutionPath.BORIS_PROTECTED)
    assert isinstance(caller, CallerIdentity)
    mcp_res = await settlement.invoke_tool(
        "execute_sepa_payout",
        {"scenario_id": "SCENARIO_CLEAN_HEATING"},
        caller,
        ExecutionPath.BORIS_PROTECTED,
    )
    assert mcp_res["status"] == SettlementStatus.SETTLED_AUTONOMOUSLY.value
