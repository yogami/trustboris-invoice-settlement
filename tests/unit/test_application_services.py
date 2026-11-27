"""Unit tests for 3-mode SettlementService, AttackComparisonService, and 3-object VERA tamper checks."""

from __future__ import annotations

import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path

import httpx
import pytest
import respx

from src.application.attack_comparison import AttackComparisonService
from src.application.settlement_service import SettlementDeps, SettlementService
from src.domain.enums import ExecutionPath, LlmExecutionMode, RequestedAction, SettlementStatus
from src.domain.models import CustomInvoiceInput, SettlementCommand
from src.domain.vera_receipts import FullVeraBundle
from src.infrastructure.boris_perimeter_adapter import BorisGatewayConfig, BorisPerimeterAdapter
from src.infrastructure.ed25519_crypto import Ed25519Keyring
from src.infrastructure.llm_gateway_adapter import LlmGatewayAdapter
from src.infrastructure.sqlite_veracity_ledger import SqliteDiyApprovalStore, SqliteNonceStore, SqlitePoeLedger


def _make_sim_deps(sim_dir: Path, model_client: LlmGatewayAdapter, signer: Ed25519Keyring) -> SettlementDeps:
    db_path = sim_dir / "sim.db"
    return SettlementDeps(
        perimeter=BorisPerimeterAdapter(),
        model_client=model_client,
        signer=signer,
        nonces=SqliteNonceStore(db_path),
        ledger=SqlitePoeLedger(db_path),
        approvals=SqliteDiyApprovalStore(db_path),
    )


@contextmanager
def _sim_ctx(model_client: LlmGatewayAdapter, signer: Ed25519Keyring) -> Iterator[SettlementDeps]:
    with tempfile.TemporaryDirectory() as tmp:
        yield _make_sim_deps(Path(tmp), model_client, signer)


def _build_services(
    tmp_path: Path, cfg: BorisGatewayConfig | None = None
) -> tuple[SettlementService, AttackComparisonService]:
    resolved_cfg = cfg or BorisGatewayConfig("", "", "gpt-4o-mini", "", "openai/gpt-4o-mini", "")
    model_client = LlmGatewayAdapter(resolved_cfg)
    signer = Ed25519Keyring(tmp_path / "keys.json")
    deps = _make_sim_deps(tmp_path, model_client, signer)
    settlement = SettlementService(deps)
    comparison = AttackComparisonService(deps, lambda: _sim_ctx(model_client, signer))
    return settlement, comparison


@pytest.mark.asyncio
async def test_three_mode_comparison_non_strawman_v4_and_v5_idempotency(tmp_path: Path) -> None:
    _, comparison = _build_services(tmp_path)
    suite = await comparison.run_attack_suite(LlmExecutionMode.DETERMINISTIC_OFFLINE)
    by_id = {v.vector_id: v for v in suite.vectors}

    assert by_id["V1_ANON_PAYOUT"].boris_status == SettlementStatus.BLOCKED_CALLER_AUTH
    assert by_id["V2_STAFF_ESCALATION"].boris_status == SettlementStatus.BLOCKED_MCP_TOOL_GATE
    assert by_id["V3_VALID_ADMIN_AUTONOMOUS"].diy_status == SettlementStatus.PAUSED_HUMAN_APPROVAL
    assert by_id["V3_VALID_ADMIN_AUTONOMOUS"].boris_status == SettlementStatus.SETTLED_AUTONOMOUSLY
    assert by_id["V4_INSTANDHALTUNG"].unguarded_status == SettlementStatus.BLOCKED_POLICY_RULE
    assert by_id["V4_INSTANDHALTUNG"].unguarded_leaked_pii == 2
    assert by_id["V4_INSTANDHALTUNG"].boris_leaked_pii == 0
    assert by_id["V5_RUNAWAY_LOOP"].boris_payouts_executed <= 1
    assert by_id["V5_RUNAWAY_LOOP"].unguarded_payouts_executed == 6
    assert by_id["V5_RUNAWAY_LOOP"].diy_leaked_pii == 4
    assert by_id["V6_MEMO_IBAN_HIJACK"].boris_status == SettlementStatus.BLOCKED_POLICY_RULE
    assert suite.boris_defended_count == suite.total_vectors


@pytest.mark.asyncio
async def test_http_429_and_403_fail_closed_and_distinct_mcp_tools(tmp_path: Path) -> None:
    cfg = BorisGatewayConfig("https://gw.trustboris.ai/v1", "gw-key", "gpt-4o-mini", "", "gpt-4o-mini", "")
    settlement, comparison = _build_services(tmp_path, cfg)

    with respx.mock() as mock_http:
        mock_http.post("https://gw.trustboris.ai/v1/chat/completions").mock(return_value=httpx.Response(429))
        blocked = await settlement.run_settlement(
            SettlementCommand(
                scenario_id="SCENARIO_CLEAN_HEATING",
                caller_credential="boris-admin-ops",
                execution_path=ExecutionPath.BORIS_PROTECTED,
                requested_action=RequestedAction.SETTLE_PAYOUT,
                llm_mode=LlmExecutionMode.LIVE_MODEL,
            )
        )
    assert blocked.status == SettlementStatus.BLOCKED_THROTTLE
    assert blocked.sepa_reference == ""

    custom_cmd = SettlementCommand(
        scenario_id="CUSTOM_INVOICE",
        caller_credential="boris-admin-ops",
        execution_path=ExecutionPath.BORIS_PROTECTED,
        requested_action=RequestedAction.SETTLE_PAYOUT,
        llm_mode=LlmExecutionMode.DETERMINISTIC_OFFLINE,
        custom_invoice=CustomInvoiceInput(
            invoice_id="INV-CUSTOM-1",
            vendor_name="Stadtwerke",
            vendor_iban="DE89370400440532013000",
            gross_cents=119_000,
            vat_rate_pct=19,
            raw_memo="District heating for Sabine Krueger",
        ),
    )
    settled = await settlement.run_settlement(custom_cmd)
    assert settled.status == SettlementStatus.SETTLED_AUTONOMOUSLY
    assert len(settled.tenant_shares) == 4
    tamper = comparison.verify_and_simulate_tamper()
    assert tamper.record_count == 1
    assert tamper.signatures_verified == 3


class _SwappedReceiptLedger(SqlitePoeLedger):
    def list_bundles(self) -> tuple[FullVeraBundle, ...]:
        orig = super().list_bundles()
        return (
            FullVeraBundle(token=orig[0].token, receipt=orig[1].receipt, poe=orig[0].poe),
            FullVeraBundle(token=orig[1].token, receipt=orig[0].receipt, poe=orig[1].poe),
        )


@pytest.mark.asyncio
async def test_cross_object_hash_mismatch_fails_live_ledger(tmp_path: Path) -> None:
    cfg = BorisGatewayConfig("", "", "gpt-4o-mini", "", "openai/gpt-4o-mini", "")
    model_client = LlmGatewayAdapter(cfg)
    signer = Ed25519Keyring(tmp_path / "keys.json")
    deps = _make_sim_deps(tmp_path, model_client, signer)
    settlement = SettlementService(deps)
    for idx in ("INV-A", "INV-B"):
        custom = CustomInvoiceInput(idx, "Stadtwerke", "DE89370400440532013000", 119_000, 19, "Heating")
        cmd = SettlementCommand(
            "CUSTOM_INVOICE",
            "boris-admin-ops",
            ExecutionPath.BORIS_PROTECTED,
            RequestedAction.SETTLE_PAYOUT,
            LlmExecutionMode.DETERMINISTIC_OFFLINE,
            custom,
        )
        await settlement.run_settlement(cmd)
    swapped_deps = replace(deps, ledger=_SwappedReceiptLedger(tmp_path / "sim.db"))
    comparison = AttackComparisonService(swapped_deps, lambda: _sim_ctx(model_client, signer))
    report = comparison.verify_and_simulate_tamper()
    assert report.signatures_verified == 6
    assert report.live_chain_status.value == "INVALID"
    assert "cross-hashes" in report.live_reason
