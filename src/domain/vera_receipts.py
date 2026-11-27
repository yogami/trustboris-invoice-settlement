"""VERA 3-object chain-of-custody schemas, RFC 8785 canonicalization, and tamper detection."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass

from src.domain.enums import ValidationStatus
from src.domain.iban_pii import count_unmasked_pii

GENESIS_HASH = "0" * 64
NONCE_TTL_SECONDS = 30
SIGNATURE_ALGO_ED25519 = "Ed25519"


def canonical_json_bytes(payload: dict[str, object]) -> bytes:
    """Serialize dictionary to deterministic RFC 8785-style canonical UTF-8 JSON."""
    rendered = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return rendered.encode("utf-8")


def sha256_hex(payload: bytes) -> str:
    """Return lowercase 64-char SHA-256 hex digest."""
    return hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True)
class PdpDecisionToken:
    """Signed Policy Decision Point authorization bound to a single-use nonce."""

    decision_id: str
    action_id: str
    agent_did: str
    tool_id: str
    request_hash: str
    authorization_nonce: str
    decision: str
    policy_bundle_hash: str
    issued_at_iso: str
    expires_at_iso: str
    signature_hex: str

    def with_signature(self, signature_hex: str) -> PdpDecisionToken:
        """Return signed immutable copy of PdpDecisionToken."""
        data = asdict(self)
        data["signature_hex"] = signature_hex
        return PdpDecisionToken(**data)


@dataclass(frozen=True)
class ToolExecutionReceipt:
    """Signed tool attestation binding nonce, request_hash, and minimized result."""

    action_id: str
    tool_id: str
    authorization_nonce: str
    request_hash: str
    vendor_iban_masked: str
    settled_cents: int
    sepa_reference: str
    result_hash: str
    issued_at_iso: str
    signature_hex: str

    def with_signature(self, signature_hex: str) -> ToolExecutionReceipt:
        """Return signed immutable copy of ToolExecutionReceipt."""
        data = asdict(self)
        data["signature_hex"] = signature_hex
        return ToolExecutionReceipt(**data)


@dataclass(frozen=True)
class ProofOfExecutionRecord:
    """Append-only PEP-signed chain entry linking previous_proof_hash and receipts."""

    sequence_number: int
    action_id: str
    agent_did: str
    tool_id: str
    decision_token_hash: str
    receipt_hash: str
    previous_proof_hash: str
    self_hash: str
    signature_hex: str
    recorded_at_iso: str

    def with_sealed(self, self_hash: str, signature_hex: str) -> ProofOfExecutionRecord:
        """Return immutable copy sealed with self_hash and Ed25519 signature."""
        data = asdict(self)
        data["self_hash"] = self_hash
        data["signature_hex"] = signature_hex
        return ProofOfExecutionRecord(**data)


@dataclass(frozen=True)
class FullVeraBundle:
    """Complete 3-object VERA proof persisted and verified together."""

    token: PdpDecisionToken
    receipt: ToolExecutionReceipt
    poe: ProofOfExecutionRecord


@dataclass(frozen=True)
class ChainVerificationReport:
    """Result of verifying hash linkage, monotonic sequence, and PII minimization."""

    status: ValidationStatus
    record_count: int
    broken_at_sequence: int
    reason: str


def pdp_token_signing_bytes(token: PdpDecisionToken) -> bytes:
    """Canonical unsigned JSON bytes for signing/verifying PdpDecisionToken."""
    body = asdict(token)
    body.pop("signature_hex", None)
    return canonical_json_bytes(body)


def receipt_signing_bytes(receipt: ToolExecutionReceipt) -> bytes:
    """Canonical unsigned JSON bytes for signing/verifying ToolExecutionReceipt."""
    body = asdict(receipt)
    body.pop("signature_hex", None)
    return canonical_json_bytes(body)


def unsigned_poe_dict(record: ProofOfExecutionRecord) -> dict[str, object]:
    """Return canonical signing dictionary excluding self_hash and signature_hex."""
    return {
        "sequence_number": record.sequence_number,
        "action_id": record.action_id,
        "agent_did": record.agent_did,
        "tool_id": record.tool_id,
        "decision_token_hash": record.decision_token_hash,
        "receipt_hash": record.receipt_hash,
        "previous_proof_hash": record.previous_proof_hash,
        "recorded_at_iso": record.recorded_at_iso,
    }


def compute_poe_self_hash(record: ProofOfExecutionRecord) -> str:
    """Compute SHA-256 hash over canonical unsigned ProofOfExecution fields."""
    return sha256_hex(canonical_json_bytes(unsigned_poe_dict(record)))


def poe_signing_bytes(record: ProofOfExecutionRecord) -> bytes:
    """Return canonical bytes signing the computed PoE self_hash directly."""
    return record.self_hash.encode("utf-8")


def assert_pii_minimized_receipt(
    receipt: ToolExecutionReceipt,
    known_names: tuple[str, ...],
) -> ValidationStatus:
    """Verify VERA §4.2.1b GDPR minimization: zero raw IBANs or names in receipts."""
    raw_text = canonical_json_bytes(asdict(receipt)).decode("utf-8")
    leaks = count_unmasked_pii(raw_text, known_names)
    return ValidationStatus.VALID if leaks == 0 else ValidationStatus.INVALID


def _link_mismatch_reason(record: ProofOfExecutionRecord, expected_prev_hash: str) -> str:
    if record.previous_proof_hash != expected_prev_hash:
        return f"Broken previous_proof_hash at seq {record.sequence_number}."
    tamper_msg = f"Payload tamper detected at seq {record.sequence_number}."
    return "" if record.self_hash == compute_poe_self_hash(record) else tamper_msg


def _validate_single_link(
    idx: int,
    record: ProofOfExecutionRecord,
    expected_prev_hash: str,
) -> str:
    if record.sequence_number != idx + 1:
        return f"Sequence gap at index {idx + 1}: found {record.sequence_number}."
    return _link_mismatch_reason(record, expected_prev_hash)


def verify_poe_chain_links(records: tuple[ProofOfExecutionRecord, ...]) -> ChainVerificationReport:
    """Verify genesis binding, monotonic sequence, and SHA-256 chain integrity."""
    expected_prev = GENESIS_HASH
    for idx, record in enumerate(records):
        error = _validate_single_link(idx, record, expected_prev)
        if error:
            return ChainVerificationReport(
                status=ValidationStatus.INVALID,
                record_count=len(records),
                broken_at_sequence=idx + 1,
                reason=error,
            )
        expected_prev = record.self_hash
    return ChainVerificationReport(
        status=ValidationStatus.VALID,
        record_count=len(records),
        broken_at_sequence=0,
        reason="All sequence numbers and SHA-256 chain hashes verified.",
    )
