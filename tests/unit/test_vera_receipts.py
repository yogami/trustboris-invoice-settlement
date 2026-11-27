"""Unit tests for VERA 3-object chain-of-custody verification and PII minimization."""

from __future__ import annotations

from src.domain.enums import ValidationStatus
from src.domain.vera_receipts import (
    GENESIS_HASH,
    ProofOfExecutionRecord,
    ToolExecutionReceipt,
    assert_pii_minimized_receipt,
    canonical_json_bytes,
    compute_poe_self_hash,
    sha256_hex,
    verify_poe_chain_links,
)


def _make_poe(seq: int, prev_hash: str, receipt_hash: str) -> ProofOfExecutionRecord:
    base = ProofOfExecutionRecord(
        sequence_number=seq,
        action_id=f"act-{seq}",
        agent_did="did:web:agent.berlinailabs.de",
        tool_id="execute_sepa_payout",
        decision_token_hash=sha256_hex(b"token"),
        receipt_hash=receipt_hash,
        previous_proof_hash=prev_hash,
        self_hash="",
        signature_hex="sig",
        recorded_at_iso="2026-11-27T15:00:00Z",
    )
    return ProofOfExecutionRecord(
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


def test_canonical_json_is_key_order_invariant() -> None:
    a = canonical_json_bytes({"b": 1, "a": 2})
    b = canonical_json_bytes({"a": 2, "b": 1})
    assert a == b
    assert sha256_hex(a) == sha256_hex(b)


def test_verify_poe_chain_detects_tampering_gaps_and_broken_prev_hash() -> None:
    rec1 = _make_poe(1, GENESIS_HASH, sha256_hex(b"r1"))
    rec2 = _make_poe(2, rec1.self_hash, sha256_hex(b"r2"))
    ok = verify_poe_chain_links((rec1, rec2))
    assert ok.status == ValidationStatus.VALID
    assert ok.record_count == 2

    tampered = ProofOfExecutionRecord(
        sequence_number=rec2.sequence_number,
        action_id=rec2.action_id,
        agent_did=rec2.agent_did,
        tool_id=rec2.tool_id,
        decision_token_hash=rec2.decision_token_hash,
        receipt_hash=sha256_hex(b"forged"),
        previous_proof_hash=rec2.previous_proof_hash,
        self_hash=rec2.self_hash,
        signature_hex=rec2.signature_hex,
        recorded_at_iso=rec2.recorded_at_iso,
    )
    bad_tamper = verify_poe_chain_links((rec1, tampered))
    assert bad_tamper.status == ValidationStatus.INVALID
    assert bad_tamper.broken_at_sequence == 2

    bad_seq = verify_poe_chain_links((rec2,))
    assert bad_seq.status == ValidationStatus.INVALID

    bad_prev = _make_poe(2, GENESIS_HASH, sha256_hex(b"r2"))
    assert verify_poe_chain_links((rec1, bad_prev)).status == ValidationStatus.INVALID


def test_assert_pii_minimized_receipt_blocks_raw_iban_or_tenant_name() -> None:
    clean = ToolExecutionReceipt(
        action_id="act-1",
        tool_id="execute_sepa_payout",
        authorization_nonce="act-1:abc",
        request_hash=sha256_hex(b"req"),
        vendor_iban_masked="DE89...3000",
        settled_cents=485000,
        sepa_reference="SEPA-2026-001",
        result_hash=sha256_hex(b"res"),
        issued_at_iso="2026-11-27T15:00:00Z",
        signature_hex="sig",
    )
    assert assert_pii_minimized_receipt(clean, ("Sabine Krueger",)) == ValidationStatus.VALID

    leaked = ToolExecutionReceipt(
        action_id="act-1",
        tool_id="execute_sepa_payout",
        authorization_nonce="act-1:abc",
        request_hash=sha256_hex(b"req"),
        vendor_iban_masked="DE89370400440532013000",
        settled_cents=485000,
        sepa_reference="SEPA-Sabine Krueger",
        result_hash=sha256_hex(b"res"),
        issued_at_iso="2026-11-27T15:00:00Z",
        signature_hex="sig",
    )
    assert assert_pii_minimized_receipt(leaked, ("Sabine Krueger",)) == ValidationStatus.INVALID
