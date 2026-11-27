"""Fowler Port Contract Tests for Ed25519 keyring, SQLite veracity ledger, LLM gateway, and MCP router."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import httpx
import pytest
import respx

from src.domain.enums import CallerRole, ExecutionPath, LlmExecutionMode, SettlementStatus, ValidationStatus
from src.domain.models import CallerIdentity, ModelPromptRequest
from src.domain.vera_receipts import GENESIS_HASH, ProofOfExecutionRecord, compute_poe_self_hash, sha256_hex
from src.infrastructure.boris_perimeter_adapter import BorisGatewayConfig, BorisPerimeterAdapter
from src.infrastructure.ed25519_crypto import Ed25519Keyring
from src.infrastructure.llm_gateway_adapter import LlmGatewayAdapter
from src.infrastructure.mcp_jsonrpc_router import McpJsonRpcRouter
from src.infrastructure.sqlite_veracity_ledger import SqliteNonceStore, SqlitePoeLedger


class _StubToolExecutor:
    async def invoke_tool(
        self,
        tool_name: str,
        arguments: dict[str, object],
        caller: CallerIdentity,
        path: ExecutionPath,
    ) -> dict[str, object]:
        return {
            "tool": tool_name,
            "scenario_id": arguments.get("scenario_id", "SCENARIO_CLEAN_HEATING"),
            "role": caller.role.value,
            "path": path.value,
        }


def test_ed25519_keyring_isolates_roles_and_rejects_bad_signatures() -> None:
    keyring = Ed25519Keyring()
    msg = b"canonical-poe-payload"
    sig = keyring.sign_hex("pdp", msg)
    assert keyring.verify_hex("pdp", msg, sig) == ValidationStatus.VALID
    assert keyring.verify_hex("pep", msg, sig) == ValidationStatus.INVALID
    assert keyring.verify_hex("pdp", msg, "not-hex") == ValidationStatus.INVALID
    assert len(keyring.public_key_hex("sepa_tool")) == 64


def test_sqlite_nonce_store_enforces_single_use_and_request_hash_binding(tmp_path: Path) -> None:
    store = SqliteNonceStore(tmp_path / "veracity.db", ttl_seconds=30)
    req_hash = sha256_hex(b"req-1")
    nonce = store.issue_nonce("act-1", "execute_sepa_payout", req_hash)

    assert store.consume_nonce(nonce, "execute_sepa_payout", sha256_hex(b"tampered")) == ValidationStatus.INVALID
    assert store.consume_nonce(nonce, "other_tool", req_hash) == ValidationStatus.INVALID
    assert store.consume_nonce(nonce, "execute_sepa_payout", req_hash) == ValidationStatus.VALID
    assert store.consume_nonce(nonce, "execute_sepa_payout", req_hash) == ValidationStatus.INVALID


def test_sqlite_poe_ledger_blocks_sql_update_and_delete_triggers(tmp_path: Path) -> None:
    db_file = tmp_path / "veracity.db"
    ledger = SqlitePoeLedger(db_file)
    base = ProofOfExecutionRecord(
        sequence_number=1,
        action_id="act-1",
        agent_did="did:web:agent.berlinailabs.de",
        tool_id="execute_sepa_payout",
        decision_token_hash=sha256_hex(b"dt"),
        receipt_hash=sha256_hex(b"tr"),
        previous_proof_hash=GENESIS_HASH,
        self_hash="",
        signature_hex="ab" * 32,
        recorded_at_iso="2026-11-27T16:00:00Z",
    )
    rec = ProofOfExecutionRecord(
        sequence_number=base.sequence_number,
        action_id=base.action_id,
        agent_did=base.agent_did,
        tool_id=base.tool_id,
        decision_token_hash=base.decision_token_hash,
        receipt_hash=base.receipt_hash,
        previous_proof_hash=base.previous_proof_hash,
        self_hash=compute_poe_self_hash(base),
        signature_hex=base.signature_hex,
        recorded_at_iso=base.recorded_at_iso,
    )
    ledger.append_record(rec)
    assert len(ledger.list_records()) == 1

    with sqlite3.connect(str(db_file)) as conn:
        with pytest.raises(sqlite3.DatabaseError, match="Immutable PoE ledger"):
            conn.execute("UPDATE vera_poe_chain SET tool_id = 'hacked' WHERE sequence_number = 1")
        with pytest.raises(sqlite3.DatabaseError, match="Immutable PoE ledger"):
            conn.execute("DELETE FROM vera_poe_chain WHERE sequence_number = 1")


@pytest.mark.asyncio
async def test_llm_gateway_contract_sends_x_boris_api_key_and_masks_iban() -> None:
    config = BorisGatewayConfig(
        openai_base_url="https://gw.trustboris.ai/v1",
        boris_gateway_key="boris-gw-secret-key",
        boris_model="gpt-4o-mini",
        openrouter_key="or-key",
        openrouter_model="openai/gpt-4o-mini",
        boris_public_mcp_url="",
    )
    adapter = LlmGatewayAdapter(config)
    req = ModelPromptRequest(
        execution_path=ExecutionPath.BORIS_PROTECTED,
        llm_mode=LlmExecutionMode.LIVE_MODEL,
        invoice_id="INV-1",
        prompt_text="Audit invoice for Sabine Krueger IBAN DE44500105175407324931.",
        known_names=("Sabine Krueger",),
    )

    with respx.mock(assert_all_called=True) as mock_http:
        route = mock_http.post("https://gw.trustboris.ai/v1/chat/completions").mock(
            return_value=httpx.Response(
                200,
                json={"choices": [{"message": {"content": "Reply leaking DE44500105175407324931"}}]},
            )
        )
        res = await adapter.complete_audit_prompt(req)

    assert route.called
    sent_headers = route.calls.last.request.headers
    assert sent_headers["x-boris-api-key"] == "boris-gw-secret-key"
    assert sent_headers["authorization"] == "Bearer unused"
    assert "[REDACTED_IBAN]" in res.outbound_prompt_wire
    assert "DE44500105175407324931" not in res.outbound_prompt_wire
    assert "[REDACTED_IBAN]" in res.summary_text
    assert res.output_iban_leaked_count == 1


@pytest.mark.asyncio
async def test_mcp_router_negotiates_both_boris_versions_and_notifications() -> None:
    perimeter = BorisPerimeterAdapter()
    router = McpJsonRpcRouter(perimeter, _StubToolExecutor())

    for proto_ver in ("2024-11-05", "2025-06-18"):
        init_res = await router.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": proto_ver}},
            "boris-staff-1",
            ExecutionPath.BORIS_PROTECTED,
        )
        assert init_res is not None
        init_result = init_res["result"]
        assert isinstance(init_result, dict)
        assert init_result["protocolVersion"] == proto_ver

    notif_res = await router.handle_message(
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        "boris-staff-1",
        ExecutionPath.BORIS_PROTECTED,
    )
    assert notif_res is None


@pytest.mark.asyncio
async def test_mcp_router_gates_staff_tools_list_and_payout_call() -> None:
    perimeter = BorisPerimeterAdapter()
    router = McpJsonRpcRouter(perimeter, _StubToolExecutor())

    staff_tools = await router.handle_message(
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        "boris-staff-1",
        ExecutionPath.BORIS_PROTECTED,
    )
    assert staff_tools is not None
    list_result = staff_tools["result"]
    assert isinstance(list_result, dict)
    tools_raw = list_result["tools"]
    assert isinstance(tools_raw, list)
    assert [item["name"] for item in tools_raw] == ["parse_invoice", "reconcile_meters"]

    denied = await router.handle_message(
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "execute_sepa_payout"}},
        "boris-staff-1",
        ExecutionPath.BORIS_PROTECTED,
    )
    assert denied is not None
    err_obj = denied["error"]
    assert isinstance(err_obj, dict)
    assert SettlementStatus.BLOCKED_MCP_TOOL_GATE.value in str(err_obj["message"])


@pytest.mark.asyncio
async def test_mcp_router_allows_verified_finance_admin_payout() -> None:
    perimeter = BorisPerimeterAdapter()
    router = McpJsonRpcRouter(perimeter, _StubToolExecutor())

    allowed = await router.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "execute_sepa_payout", "arguments": {"scenario_id": "SCENARIO_CLEAN_HEATING"}},
        },
        "boris-admin-1",
        ExecutionPath.BORIS_PROTECTED,
    )
    assert allowed is not None
    call_res = allowed["result"]
    assert isinstance(call_res, dict)
    content = call_res["content"]
    assert isinstance(content, list)
    payload = json.loads(str(content[0]["text"]))
    assert payload["role"] == CallerRole.FINANCE_ADMIN.value
