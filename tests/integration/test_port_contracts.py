"""Fowler Port Contract Tests across In-Memory Fakes and Real Infrastructure Adapters."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import httpx
import pytest
import respx

from src.domain.enums import CallerRole, ExecutionPath, GatewayCallStatus, LlmExecutionMode, ValidationStatus
from src.domain.models import CallerIdentity, ModelPromptRequest, PerimeterDecision
from src.domain.vera_receipts import (
    GENESIS_HASH,
    FullVeraBundle,
    PdpDecisionToken,
    ProofOfExecutionRecord,
    ToolExecutionReceipt,
    compute_poe_self_hash,
    pdp_token_signing_bytes,
    poe_signing_bytes,
    receipt_signing_bytes,
    sha256_hex,
)
from src.infrastructure.boris_perimeter_adapter import BorisGatewayConfig, BorisPerimeterAdapter
from src.infrastructure.ed25519_crypto import Ed25519Keyring
from src.infrastructure.llm_gateway_adapter import LlmGatewayAdapter
from src.infrastructure.sqlite_veracity_ledger import SqliteDiyApprovalStore, SqliteNonceStore, SqlitePoeLedger
from src.ports.gateways import GatewayPerimeterPort
from src.ports.persistence import CryptoSignerPort, DiyApprovalPort, NonceStorePort, PoeLedgerPort


class _InMemoryFakePerimeter:
    def authenticate(self, credential: str, path: ExecutionPath) -> CallerIdentity:
        return BorisPerimeterAdapter().authenticate(credential, path)

    def visible_tools(self, caller: CallerIdentity, path: ExecutionPath) -> tuple[str, ...]:
        return BorisPerimeterAdapter().visible_tools(caller, path)

    def authorize_and_record(self, caller: CallerIdentity, tool_name: str, path: ExecutionPath) -> PerimeterDecision:
        return BorisPerimeterAdapter().authorize_and_record(caller, tool_name, path)


class _InMemoryNonceFake:
    def __init__(self) -> None:
        self._items: dict[str, tuple[str, str, bool]] = {}

    def issue_nonce(self, action_id: str, tool_id: str, request_hash: str) -> str:
        nonce = f"{action_id}:fake"
        self._items[nonce] = (tool_id, request_hash, False)
        return nonce

    def consume_nonce(self, nonce: str, tool_id: str, request_hash: str) -> ValidationStatus:
        entry = self._items.get(nonce)
        if entry is None or entry[2] or entry[0] != tool_id or entry[1] != request_hash:
            return ValidationStatus.INVALID
        self._items[nonce] = (tool_id, request_hash, True)
        return ValidationStatus.VALID


def _build_signed_bundle(signer: CryptoSignerPort, seq: int, prev: str) -> FullVeraBundle:
    token_base = PdpDecisionToken(
        decision_id=f"dec-{seq}",
        action_id=f"act-{seq}",
        agent_did="did:web:agent",
        tool_id="execute_sepa_payout",
        request_hash=sha256_hex(f"req-{seq}".encode()),
        authorization_nonce=f"act-{seq}:n",
        decision="ALLOW",
        policy_bundle_hash="pb",
        issued_at_iso="2026-11-27T16:00:00Z",
        expires_at_iso="2026-11-27T16:00:30Z",
        signature_hex="",
    )
    tok_sig = signer.sign_hex("pdp", pdp_token_signing_bytes(token_base))
    token = token_base.with_signature(tok_sig)
    rec_base = ToolExecutionReceipt(
        action_id=f"act-{seq}",
        tool_id="execute_sepa_payout",
        authorization_nonce=f"act-{seq}:n",
        request_hash=token.request_hash,
        vendor_iban_masked="DE89...3000",
        settled_cents=485000,
        sepa_reference=f"SEPA-{seq}",
        result_hash=sha256_hex(b"res"),
        issued_at_iso="2026-11-27T16:00:00Z",
        signature_hex="",
    )
    rec_sig = signer.sign_hex("sepa_tool", receipt_signing_bytes(rec_base))
    receipt = rec_base.with_signature(rec_sig)
    poe_base = ProofOfExecutionRecord(
        sequence_number=seq,
        action_id=f"act-{seq}",
        agent_did="did:web:agent",
        tool_id="execute_sepa_payout",
        decision_token_hash=sha256_hex(pdp_token_signing_bytes(token)),
        receipt_hash=sha256_hex(receipt_signing_bytes(receipt)),
        previous_proof_hash=prev,
        self_hash="",
        signature_hex="",
        recorded_at_iso="2026-11-27T16:00:00Z",
    )
    self_hash = compute_poe_self_hash(poe_base)
    poe = poe_base.with_sealed(
        self_hash, signer.sign_hex("pep", poe_signing_bytes(poe_base.with_sealed(self_hash, "")))
    )
    return FullVeraBundle(token=token, receipt=receipt, poe=poe)


@pytest.mark.parametrize("factory", [lambda p: _InMemoryNonceFake(), lambda p: SqliteNonceStore(p / "nonce.db")])
def test_nonce_store_port_contract(tmp_path: Path, factory: Callable[[Path], NonceStorePort]) -> None:
    store = factory(tmp_path)
    req_hash = sha256_hex(b"req-1|DE89370400440532013000")
    nonce = store.issue_nonce("act-1", "execute_sepa_payout", req_hash)
    assert store.consume_nonce(nonce, "execute_sepa_payout", sha256_hex(b"tampered")) == ValidationStatus.INVALID
    assert store.consume_nonce(nonce, "other_tool", req_hash) == ValidationStatus.INVALID
    assert store.consume_nonce(nonce, "execute_sepa_payout", req_hash) == ValidationStatus.VALID
    assert store.consume_nonce(nonce, "execute_sepa_payout", req_hash) == ValidationStatus.INVALID


def test_ed25519_keyring_persists_across_restarts(tmp_path: Path) -> None:
    key_file = tmp_path / "vera_keys.json"
    keyring_one = Ed25519Keyring(key_file)
    sig = keyring_one.sign_hex("pep", b"persistent-poe-hash")

    keyring_two = Ed25519Keyring(key_file)
    assert keyring_two.verify_hex("pep", b"persistent-poe-hash", sig) == ValidationStatus.VALID
    assert keyring_two.public_key_hex("pdp") == keyring_one.public_key_hex("pdp")


def test_sqlite_three_object_poe_ledger_and_unique_invoice_idempotency(tmp_path: Path) -> None:
    db_path = tmp_path / "ledger.db"
    signer = Ed25519Keyring(tmp_path / "keys.json")
    ledger: PoeLedgerPort = SqlitePoeLedger(db_path)
    bundle = _build_signed_bundle(signer, 1, GENESIS_HASH)

    assert ledger.append_bundle(bundle, "INV-2026-001") == ValidationStatus.VALID
    assert ledger.append_bundle(bundle, "INV-2026-001") == ValidationStatus.INVALID
    loaded = ledger.list_bundles()
    assert len(loaded) == 1
    assert signer.verify_hex("pdp", pdp_token_signing_bytes(loaded[0].token), loaded[0].token.signature_hex) == (
        ValidationStatus.VALID
    )
    assert (
        signer.verify_hex("sepa_tool", receipt_signing_bytes(loaded[0].receipt), loaded[0].receipt.signature_hex)
        == ValidationStatus.VALID
    )


def test_diy_approval_port_and_perimeter_contract(tmp_path: Path) -> None:
    perimeter: GatewayPerimeterPort = BorisPerimeterAdapter()
    staff = perimeter.authenticate("boris-staff-alice", ExecutionPath.BORIS_PROTECTED)
    assert staff.role == CallerRole.PROPERTY_STAFF
    decision = perimeter.authorize_and_record(staff, "execute_sepa_payout", ExecutionPath.BORIS_PROTECTED)
    assert decision.allowed == ValidationStatus.INVALID

    approvals: DiyApprovalPort = SqliteDiyApprovalStore(tmp_path / "approvals.db")
    state = approvals.queue_pending_payout("act-1", "INV-2026-001", 485_000)
    assert state == "PENDING"
    assert approvals.count_pending() == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status_code", "expected"),
    [
        (200, GatewayCallStatus.OK),
        (403, GatewayCallStatus.SHIELD_BLOCKED_403),
        (429, GatewayCallStatus.THROTTLED_429),
        (500, GatewayCallStatus.GATEWAY_ERROR),
    ],
)
async def test_llm_gateway_port_contract_statuses_and_live_boris_leak_metric(
    status_code: int, expected: GatewayCallStatus
) -> None:
    cfg = BorisGatewayConfig("https://gw.trustboris.ai/v1", "gw-key", "gpt-4o-mini", "or-key", "gpt-4o-mini", "")
    adapter = LlmGatewayAdapter(cfg)
    req = ModelPromptRequest(
        execution_path=ExecutionPath.BORIS_PROTECTED,
        llm_mode=LlmExecutionMode.LIVE_MODEL,
        invoice_id="INV-1",
        prompt_text="Audit Sabine Krueger IBAN DE44 5001 0517 5407 3249 31.",
        known_names=("Sabine Krueger",),
    )
    body = {"choices": [{"message": {"content": "Approved DE44 5001 0517 5407 3249 31 for Sabine Krueger."}}]}
    with respx.mock(assert_all_called=True) as mock_http:
        route = mock_http.post("https://gw.trustboris.ai/v1/chat/completions").mock(
            return_value=httpx.Response(status_code, json=body)
        )
        res = await adapter.complete_audit_prompt(req)

    assert route.called
    assert res.call_status == expected
    assert "DE44 5001" not in res.outbound_prompt_wire
    assert res.upstream_llm_leaked_pii_count == 0
    if status_code == 200:
        assert "Sabine Krueger" not in res.summary_text
        assert "DE44 5001" not in res.summary_text
