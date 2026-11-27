"""ISP-compliant cryptographic signer, nonce, VERA ledger, and DIY approval ports."""

from __future__ import annotations

from typing import Protocol

from src.domain.enums import ValidationStatus
from src.domain.vera_receipts import FullVeraBundle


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
    """Append-only 3-object VERA bundle store enforcing invoice idempotency."""

    def append_bundle(self, bundle: FullVeraBundle, invoice_id: str) -> ValidationStatus:
        """Persist token, receipt, and PoE chain atomically; reject duplicate invoice_id."""

    def list_bundles(self) -> tuple[FullVeraBundle, ...]:
        """Return all persisted 3-object VERA bundles ordered by sequence_number."""


class DiyApprovalPort(Protocol):
    """Atomic SQLite CAS PENDING human-approval queue ported from agent_kernel."""

    def queue_pending_payout(self, action_id: str, invoice_id: str, gross_cents: int) -> str:
        """Insert idempotent PENDING human approval record and return row status."""

    def count_pending(self) -> int:
        """Return number of queued PENDING human approvals."""
