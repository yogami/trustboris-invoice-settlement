"""SQLite WAL single-use nonce store, 3-object VERA ledger, and DIY approval queue."""

from __future__ import annotations

import secrets
import sqlite3
import time
from datetime import UTC, datetime
from pathlib import Path

from src.domain.enums import ValidationStatus
from src.domain.vera_receipts import (
    NONCE_TTL_SECONDS,
    FullVeraBundle,
    PdpDecisionToken,
    ProofOfExecutionRecord,
    ToolExecutionReceipt,
)

NONCE_RANDOM_BYTES = 16

SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS vera_nonces (
    nonce TEXT PRIMARY KEY,
    action_id TEXT NOT NULL,
    tool_id TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    expires_at REAL NOT NULL,
    consumed INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS vera_pdp_tokens (
    action_id TEXT PRIMARY KEY,
    decision_id TEXT NOT NULL,
    agent_did TEXT NOT NULL,
    tool_id TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    authorization_nonce TEXT NOT NULL,
    decision TEXT NOT NULL,
    policy_bundle_hash TEXT NOT NULL,
    issued_at_iso TEXT NOT NULL,
    expires_at_iso TEXT NOT NULL,
    signature_hex TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS vera_tool_receipts (
    action_id TEXT PRIMARY KEY,
    tool_id TEXT NOT NULL,
    authorization_nonce TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    vendor_iban_masked TEXT NOT NULL,
    settled_cents INTEGER NOT NULL,
    sepa_reference TEXT NOT NULL,
    result_hash TEXT NOT NULL,
    issued_at_iso TEXT NOT NULL,
    signature_hex TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS vera_poe_chain (
    sequence_number INTEGER PRIMARY KEY,
    invoice_id TEXT NOT NULL UNIQUE,
    action_id TEXT NOT NULL,
    agent_did TEXT NOT NULL,
    tool_id TEXT NOT NULL,
    decision_token_hash TEXT NOT NULL,
    receipt_hash TEXT NOT NULL,
    previous_proof_hash TEXT NOT NULL,
    self_hash TEXT NOT NULL,
    signature_hex TEXT NOT NULL,
    recorded_at_iso TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS diy_pending_approvals (
    action_id TEXT PRIMARY KEY,
    invoice_id TEXT NOT NULL UNIQUE,
    gross_cents INTEGER NOT NULL,
    status TEXT NOT NULL,
    created_at_iso TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS prevent_poe_update BEFORE UPDATE ON vera_poe_chain
BEGIN SELECT RAISE(ABORT, 'Immutable PoE ledger: UPDATE forbidden'); END;
CREATE TRIGGER IF NOT EXISTS prevent_poe_delete BEFORE DELETE ON vera_poe_chain
BEGIN SELECT RAISE(ABORT, 'Immutable PoE ledger: DELETE forbidden'); END;
CREATE TRIGGER IF NOT EXISTS prevent_pdp_update BEFORE UPDATE ON vera_pdp_tokens
BEGIN SELECT RAISE(ABORT, 'Immutable PDP table: UPDATE forbidden'); END;
CREATE TRIGGER IF NOT EXISTS prevent_pdp_delete BEFORE DELETE ON vera_pdp_tokens
BEGIN SELECT RAISE(ABORT, 'Immutable PDP table: DELETE forbidden'); END;
CREATE TRIGGER IF NOT EXISTS prevent_rcpt_update BEFORE UPDATE ON vera_tool_receipts
BEGIN SELECT RAISE(ABORT, 'Immutable receipt table: UPDATE forbidden'); END;
CREATE TRIGGER IF NOT EXISTS prevent_rcpt_delete BEFORE DELETE ON vera_tool_receipts
BEGIN SELECT RAISE(ABORT, 'Immutable receipt table: DELETE forbidden'); END;
"""


def _open_db(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    return conn


def _init_schema(db_path: Path) -> None:
    with _open_db(db_path) as conn:
        conn.executescript(SCHEMA_SQL)


class SqliteNonceStore:
    """Single-use TTL-bound authorization nonce store backed by SQLite WAL."""

    def __init__(self, db_path: Path, ttl_seconds: int = NONCE_TTL_SECONDS) -> None:
        self._db_path = db_path
        self._ttl_seconds = ttl_seconds
        _init_schema(db_path)

    def issue_nonce(self, action_id: str, tool_id: str, request_hash: str) -> str:
        """Issue and store a cryptographically random nonce bound to tool and request_hash."""
        nonce = f"{action_id}:{secrets.token_hex(NONCE_RANDOM_BYTES)}"
        expires_at = time.time() + self._ttl_seconds
        with _open_db(self._db_path) as conn:
            conn.execute(
                "INSERT INTO vera_nonces (nonce, action_id, tool_id, request_hash, expires_at, consumed) "
                "VALUES (?, ?, ?, ?, ?, 0)",
                (nonce, action_id, tool_id, request_hash, expires_at),
            )
        return nonce

    def _is_active(self, row: sqlite3.Row | None) -> bool:
        if row is None or int(row["consumed"]) != 0:
            return False
        return time.time() <= float(row["expires_at"])

    def _is_consumable(self, row: sqlite3.Row | None, tool_id: str, request_hash: str) -> bool:
        if not self._is_active(row):
            return False
        assert row is not None
        return str(row["tool_id"]) == tool_id and str(row["request_hash"]) == request_hash

    def _claim_valid_nonce(self, conn: sqlite3.Connection, nonce: str) -> ValidationStatus:
        cur = conn.execute("UPDATE vera_nonces SET consumed = 1 WHERE nonce = ? AND consumed = 0", (nonce,))
        return ValidationStatus.VALID if cur.rowcount == 1 else ValidationStatus.INVALID

    def consume_nonce(self, nonce: str, tool_id: str, request_hash: str) -> ValidationStatus:
        """Consume nonce atomically only if unconsumed, unexpired, and bound to tool+request."""
        with _open_db(self._db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT tool_id, request_hash, expires_at, consumed FROM vera_nonces WHERE nonce = ?",
                (nonce,),
            ).fetchone()
            if not self._is_consumable(row, tool_id, request_hash):
                conn.rollback()
                return ValidationStatus.INVALID
            return self._claim_valid_nonce(conn, nonce)


def _insert_pdp_token(conn: sqlite3.Connection, token: PdpDecisionToken) -> None:
    conn.execute(
        "INSERT INTO vera_pdp_tokens (action_id, decision_id, agent_did, tool_id, request_hash, "
        "authorization_nonce, decision, policy_bundle_hash, issued_at_iso, expires_at_iso, signature_hex) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            token.action_id,
            token.decision_id,
            token.agent_did,
            token.tool_id,
            token.request_hash,
            token.authorization_nonce,
            token.decision,
            token.policy_bundle_hash,
            token.issued_at_iso,
            token.expires_at_iso,
            token.signature_hex,
        ),
    )


def _insert_tool_receipt(conn: sqlite3.Connection, receipt: ToolExecutionReceipt) -> None:
    conn.execute(
        "INSERT INTO vera_tool_receipts (action_id, tool_id, authorization_nonce, request_hash, "
        "vendor_iban_masked, settled_cents, sepa_reference, result_hash, issued_at_iso, signature_hex) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            receipt.action_id,
            receipt.tool_id,
            receipt.authorization_nonce,
            receipt.request_hash,
            receipt.vendor_iban_masked,
            receipt.settled_cents,
            receipt.sepa_reference,
            receipt.result_hash,
            receipt.issued_at_iso,
            receipt.signature_hex,
        ),
    )


def _insert_poe_record(conn: sqlite3.Connection, poe: ProofOfExecutionRecord, invoice_id: str) -> None:
    conn.execute(
        "INSERT INTO vera_poe_chain (sequence_number, invoice_id, action_id, agent_did, tool_id, "
        "decision_token_hash, receipt_hash, previous_proof_hash, self_hash, signature_hex, recorded_at_iso) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            poe.sequence_number,
            invoice_id,
            poe.action_id,
            poe.agent_did,
            poe.tool_id,
            poe.decision_token_hash,
            poe.receipt_hash,
            poe.previous_proof_hash,
            poe.self_hash,
            poe.signature_hex,
            poe.recorded_at_iso,
        ),
    )


def _row_to_token(row: sqlite3.Row) -> PdpDecisionToken:
    return PdpDecisionToken(
        decision_id=str(row["decision_id"]),
        action_id=str(row["action_id"]),
        agent_did=str(row["agent_did"]),
        tool_id=str(row["pdp_tool_id"]),
        request_hash=str(row["pdp_request_hash"]),
        authorization_nonce=str(row["pdp_nonce"]),
        decision=str(row["decision"]),
        policy_bundle_hash=str(row["policy_bundle_hash"]),
        issued_at_iso=str(row["pdp_issued_at"]),
        expires_at_iso=str(row["expires_at_iso"]),
        signature_hex=str(row["pdp_sig"]),
    )


def _row_to_receipt(row: sqlite3.Row) -> ToolExecutionReceipt:
    return ToolExecutionReceipt(
        action_id=str(row["action_id"]),
        tool_id=str(row["rcpt_tool_id"]),
        authorization_nonce=str(row["rcpt_nonce"]),
        request_hash=str(row["rcpt_request_hash"]),
        vendor_iban_masked=str(row["vendor_iban_masked"]),
        settled_cents=int(row["settled_cents"]),
        sepa_reference=str(row["sepa_reference"]),
        result_hash=str(row["result_hash"]),
        issued_at_iso=str(row["rcpt_issued_at"]),
        signature_hex=str(row["rcpt_sig"]),
    )


def _row_to_poe(row: sqlite3.Row) -> ProofOfExecutionRecord:
    return ProofOfExecutionRecord(
        sequence_number=int(row["sequence_number"]),
        action_id=str(row["action_id"]),
        agent_did=str(row["agent_did"]),
        tool_id=str(row["poe_tool_id"]),
        decision_token_hash=str(row["decision_token_hash"]),
        receipt_hash=str(row["receipt_hash"]),
        previous_proof_hash=str(row["previous_proof_hash"]),
        self_hash=str(row["self_hash"]),
        signature_hex=str(row["poe_sig"]),
        recorded_at_iso=str(row["recorded_at_iso"]),
    )


LIST_BUNDLES_SQL = """
SELECT
    c.sequence_number, c.action_id, c.agent_did, c.tool_id AS poe_tool_id,
    c.decision_token_hash, c.receipt_hash, c.previous_proof_hash, c.self_hash,
    c.signature_hex AS poe_sig, c.recorded_at_iso,
    p.decision_id, p.tool_id AS pdp_tool_id, p.request_hash AS pdp_request_hash,
    p.authorization_nonce AS pdp_nonce, p.decision, p.policy_bundle_hash,
    p.issued_at_iso AS pdp_issued_at, p.expires_at_iso, p.signature_hex AS pdp_sig,
    r.tool_id AS rcpt_tool_id, r.authorization_nonce AS rcpt_nonce,
    r.request_hash AS rcpt_request_hash, r.vendor_iban_masked, r.settled_cents,
    r.sepa_reference, r.result_hash, r.issued_at_iso AS rcpt_issued_at,
    r.signature_hex AS rcpt_sig
FROM vera_poe_chain c
JOIN vera_pdp_tokens p ON p.action_id = c.action_id
JOIN vera_tool_receipts r ON r.action_id = c.action_id
ORDER BY c.sequence_number ASC
"""


class SqlitePoeLedger:
    """Append-only 3-object VERA ledger enforcing invoice idempotency."""

    def __init__(self, db_path: Path) -> None:
        self._db_path = db_path
        _init_schema(db_path)

    def append_bundle(self, bundle: FullVeraBundle, invoice_id: str) -> ValidationStatus:
        """Persist token, receipt, and PoE atomically; return INVALID on duplicate invoice."""
        with _open_db(self._db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                _insert_pdp_token(conn, bundle.token)
                _insert_tool_receipt(conn, bundle.receipt)
                _insert_poe_record(conn, bundle.poe, invoice_id)
            except sqlite3.IntegrityError:
                conn.rollback()
                return ValidationStatus.INVALID
        return ValidationStatus.VALID

    def list_bundles(self) -> tuple[FullVeraBundle, ...]:
        """Return all persisted 3-object VERA bundles ordered by sequence_number."""
        with _open_db(self._db_path) as conn:
            rows = conn.execute(LIST_BUNDLES_SQL).fetchall()
        return tuple(FullVeraBundle(_row_to_token(row), _row_to_receipt(row), _row_to_poe(row)) for row in rows)


class SqliteDiyApprovalStore:
    """Idempotent SQLite CAS PENDING human-approval queue ported from agent_kernel."""

    def __init__(self, db_path: Path) -> None:
        self._db_path = db_path
        _init_schema(db_path)

    def queue_pending_payout(self, action_id: str, invoice_id: str, gross_cents: int) -> str:
        """Queue PENDING human approval atomically via CAS unique invoice lock."""
        now_iso = datetime.now(UTC).isoformat()
        with _open_db(self._db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT OR IGNORE INTO diy_pending_approvals "
                "(action_id, invoice_id, gross_cents, status, created_at_iso) "
                "VALUES (?, ?, ?, 'PENDING', ?)",
                (action_id, invoice_id, gross_cents, now_iso),
            )
            row = conn.execute(
                "SELECT status FROM diy_pending_approvals WHERE invoice_id = ?",
                (invoice_id,),
            ).fetchone()
        return str(row["status"]) if row is not None else "PENDING"

    def count_pending(self) -> int:
        """Count queued PENDING human approval records."""
        with _open_db(self._db_path) as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM diy_pending_approvals WHERE status = 'PENDING'").fetchone()
        return int(row["cnt"]) if row is not None else 0
