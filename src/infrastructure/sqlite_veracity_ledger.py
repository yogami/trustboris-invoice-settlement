"""SQLite WAL single-use nonce store and append-only ProofOfExecution ledger."""

from __future__ import annotations

import secrets
import sqlite3
import time
from pathlib import Path

from src.domain.enums import ValidationStatus
from src.domain.vera_receipts import NONCE_TTL_SECONDS, ProofOfExecutionRecord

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
CREATE TABLE IF NOT EXISTS vera_poe_chain (
    sequence_number INTEGER PRIMARY KEY,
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
CREATE TRIGGER IF NOT EXISTS prevent_poe_update
BEFORE UPDATE ON vera_poe_chain
BEGIN
    SELECT RAISE(ABORT, 'Immutable PoE ledger: UPDATE forbidden');
END;
CREATE TRIGGER IF NOT EXISTS prevent_poe_delete
BEFORE DELETE ON vera_poe_chain
BEGIN
    SELECT RAISE(ABORT, 'Immutable PoE ledger: DELETE forbidden');
END;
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

    def _is_active_nonce(self, row: sqlite3.Row | None) -> bool:
        if row is None or int(row["consumed"]) != 0:
            return False
        return time.time() <= float(row["expires_at"])

    def _matches_binding(
        self,
        row: sqlite3.Row | None,
        tool_id: str,
        request_hash: str,
    ) -> bool:
        if not self._is_active_nonce(row):
            return False
        assert row is not None
        return str(row["tool_id"]) == tool_id and str(row["request_hash"]) == request_hash

    def _claim_valid_nonce(self, conn: sqlite3.Connection, nonce: str) -> ValidationStatus:
        cur = conn.execute(
            "UPDATE vera_nonces SET consumed = 1 WHERE nonce = ? AND consumed = 0",
            (nonce,),
        )
        return ValidationStatus.VALID if cur.rowcount == 1 else ValidationStatus.INVALID

    def consume_nonce(self, nonce: str, tool_id: str, request_hash: str) -> ValidationStatus:
        """Consume nonce atomically only if unconsumed, unexpired, and bound to tool+request."""
        with _open_db(self._db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT tool_id, request_hash, expires_at, consumed FROM vera_nonces WHERE nonce = ?",
                (nonce,),
            ).fetchone()
            if not self._matches_binding(row, tool_id, request_hash):
                conn.rollback()
                return ValidationStatus.INVALID
            return self._claim_valid_nonce(conn, nonce)


class SqlitePoeLedger:
    """Append-only ProofOfExecution chain enforced by SQLite triggers."""

    def __init__(self, db_path: Path) -> None:
        self._db_path = db_path
        _init_schema(db_path)

    def append_record(self, record: ProofOfExecutionRecord) -> None:
        """Persist a new PoE record to the append-only SQLite chain."""
        with _open_db(self._db_path) as conn:
            conn.execute(
                "INSERT INTO vera_poe_chain ("
                "sequence_number, action_id, agent_did, tool_id, decision_token_hash, "
                "receipt_hash, previous_proof_hash, self_hash, signature_hex, recorded_at_iso"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    record.sequence_number,
                    record.action_id,
                    record.agent_did,
                    record.tool_id,
                    record.decision_token_hash,
                    record.receipt_hash,
                    record.previous_proof_hash,
                    record.self_hash,
                    record.signature_hex,
                    record.recorded_at_iso,
                ),
            )

    def _row_to_record(self, row: sqlite3.Row) -> ProofOfExecutionRecord:
        return ProofOfExecutionRecord(
            sequence_number=int(row["sequence_number"]),
            action_id=str(row["action_id"]),
            agent_did=str(row["agent_did"]),
            tool_id=str(row["tool_id"]),
            decision_token_hash=str(row["decision_token_hash"]),
            receipt_hash=str(row["receipt_hash"]),
            previous_proof_hash=str(row["previous_proof_hash"]),
            self_hash=str(row["self_hash"]),
            signature_hex=str(row["signature_hex"]),
            recorded_at_iso=str(row["recorded_at_iso"]),
        )

    def list_records(self) -> tuple[ProofOfExecutionRecord, ...]:
        """Return all persisted PoE records ordered by sequence_number."""
        with _open_db(self._db_path) as conn:
            rows = conn.execute("SELECT * FROM vera_poe_chain ORDER BY sequence_number ASC").fetchall()
        return tuple(self._row_to_record(row) for row in rows)
