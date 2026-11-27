"""ISP-compliant cryptographic signer, nonce, and PoE ledger ports."""

from __future__ import annotations

from typing import Protocol

from src.domain.enums import ValidationStatus
from src.domain.vera_receipts import ProofOfExecutionRecord


class CryptoSignerPort(Protocol):
    """Isolated Ed25519 signing keys per VERA trust role."""

    def sign_hex(self, key_role: str, payload: bytes) -> str:
        """Sign canonical bytes using the isolated key for key_role."""

    def verify_hex(self, key_role: str, payload: bytes, signature_hex: str) -> ValidationStatus:
        """Verify Ed25519 hex signature for key_role."""

    def public_key_hex(self, key_role: str) -> str:
        """Return hex-encoded public key for independent verification."""


class NonceStorePort(Protocol):
    """Single-use TTL-bound authorization nonce store."""

    def issue_nonce(self, action_id: str, tool_id: str, request_hash: str) -> str:
        """Issue and persist a fresh authorization nonce."""

    def consume_nonce(self, nonce: str, tool_id: str, request_hash: str) -> ValidationStatus:
        """Validate existence, TTL, single-use, tool_id, and request_hash."""


class PoeLedgerPort(Protocol):
    """Append-only ProofOfExecution chain store."""

    def append_record(self, record: ProofOfExecutionRecord) -> None:
        """Persist a new PoE link at the tail of the chain."""

    def list_records(self) -> tuple[ProofOfExecutionRecord, ...]:
        """Return all PoE records ordered by sequence_number."""
