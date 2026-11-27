"""Unit tests for VERA 3-object Ed25519 signing, self_hash binding, and chain links."""

from __future__ import annotations

from src.domain.enums import ValidationStatus
from src.domain.vera_receipts import (
    GENESIS_HASH,
    FullVeraBundle,
    PdpDecisionToken,
    ProofOfExecutionRecord,
    ToolExecutionReceipt,
    assert_pii_minimized_receipt,
    compute_poe_self_hash,
    pdp_token_signing_bytes,
    poe_signing_bytes,
    receipt_signing_bytes,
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
    return base.with_sealed(compute_poe_self_hash(base), "sig")


def test_poe_signing_bytes_bind_self_hash_directly() -> None:
    rec = _make_poe(1, GENESIS_HASH, sha256_hex(b"r1"))
    assert poe_signing_bytes(rec) == rec.self_hash.encode("utf-8")


def test_verify_poe_chain_and_full_vera_bundle_helpers() -> None:
    rec1 = _make_poe(1, GENESIS_HASH, sha256_hex(b"r1"))
    rec2 = _make_poe(2, rec1.self_hash, sha256_hex(b"r2"))
    assert verify_poe_chain_links((rec1, rec2)).status == ValidationStatus.VALID

    tampered = rec2.with_sealed(rec2.self_hash, "tampered-sig")
    forged = ProofOfExecutionRecord(
        sequence_number=tampered.sequence_number,
        action_id=tampered.action_id,
        agent_did=tampered.agent_did,
        tool_id=tampered.tool_id,
        decision_token_hash=tampered.decision_token_hash,
        receipt_hash=sha256_hex(b"forged"),
        previous_proof_hash=tampered.previous_proof_hash,
        self_hash=tampered.self_hash,
        signature_hex=tampered.signature_hex,
        recorded_at_iso=tampered.recorded_at_iso,
    )
    assert verify_poe_chain_links((rec1, forged)).status == ValidationStatus.INVALID


def test_pdp_receipt_signing_bytes_and_pii_minimization() -> None:
    token = PdpDecisionToken(
        decision_id="dec-1",
        action_id="act-1",
        agent_did="did:web:agent",
        tool_id="execute_sepa_payout",
        request_hash="abc",
        authorization_nonce="act-1:123",
        decision="ALLOW",
        policy_bundle_hash="pb",
        issued_at_iso="2026-11-27T15:00:00Z",
        expires_at_iso="2026-11-27T15:00:30Z",
        signature_hex="sig-pdp",
    )
    receipt = ToolExecutionReceipt(
        action_id="act-1",
        tool_id="execute_sepa_payout",
        authorization_nonce="act-1:123",
        request_hash="abc",
        vendor_iban_masked="DE89...3000",
        settled_cents=485000,
        sepa_reference="SEPA-2026-001",
        result_hash="res",
        issued_at_iso="2026-11-27T15:00:00Z",
        signature_hex="sig-tool",
    )
    bundle = FullVeraBundle(token=token, receipt=receipt, poe=_make_poe(1, GENESIS_HASH, sha256_hex(b"r")))
    assert b"sig-pdp" not in pdp_token_signing_bytes(bundle.token)
    assert b"sig-tool" not in receipt_signing_bytes(bundle.receipt)
    assert assert_pii_minimized_receipt(receipt, ("Sabine Krueger",)) == ValidationStatus.VALID
