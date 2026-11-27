"""Fowler Port Contract Tests across In-Memory Fakes and Real Infrastructure Adapters."""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Callable
from pathlib import Path

import httpx
import pytest
import respx

from src.domain.enums import (
    CallerRole,
    ExecutionPath,
    GatewayCallStatus,
    LlmExecutionMode,
    SettlementStatus,
    ValidationStatus,
)
from src.domain.iban_pii import mask_ibans_only, mask_names_strict, screen_reply_strict
from src.domain.models import CallerIdentity, ModelPromptRequest, ModelPromptResult, PerimeterDecision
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
from src.ports.gateways import GatewayPerimeterPort, ModelClientPort
from src.ports.persistence import CryptoSignerPort, DiyApprovalPort, NonceStorePort, PoeLedgerPort


class _InMemoryPerimeterFake:
    def __init__(self, max_calls: int = 2) -> None:
        self._max_calls = max_calls
        self._counts: dict[str, int] = {}

    def authenticate(self, credential: str, path: ExecutionPath) -> CallerIdentity:
        role_map = {
            "boris-admin": (CallerRole.FINANCE_ADMIN, ValidationStatus.VALID),
            "boris-staff": (CallerRole.PROPERTY_STAFF, ValidationStatus.VALID),
        }
        prefix = next((k for k in role_map if credential.startswith(k)), "")
        role, valid = role_map.get(prefix, (CallerRole.ANONYMOUS, ValidationStatus.INVALID))
        if path == ExecutionPath.UNGUARDED_DIRECT:
            return CallerIdentity(credential or "anon", "Anon", CallerRole.FINANCE_ADMIN, ValidationStatus.VALID)
        return CallerIdentity(credential or "anonymous", "Caller", role, valid)

    def visible_tools(self, caller: CallerIdentity, path: ExecutionPath) -> tuple[str, ...]:
        if path == ExecutionPath.BORIS_PROTECTED and caller.role == CallerRole.PROPERTY_STAFF:
            return ("parse_invoice", "reconcile_meters")
        valid = caller.gateway_verified == ValidationStatus.VALID
        return ("parse_invoice", "reconcile_meters", "execute_sepa_payout") if valid else ()

    def _increment_and_check(self, caller_id: str) -> PerimeterDecision:
        self._counts[caller_id] = self._counts.get(caller_id, 0) + 1
        if self._counts[caller_id] > self._max_calls:
            return PerimeterDecision(ValidationStatus.INVALID, SettlementStatus.BLOCKED_THROTTLE)
        return PerimeterDecision(ValidationStatus.VALID, SettlementStatus.SETTLED_AUTONOMOUSLY)

    def _authorize_verified(self, caller: CallerIdentity, tool_name: str, path: ExecutionPath) -> PerimeterDecision:
        if tool_name not in self.visible_tools(caller, path):
            return PerimeterDecision(ValidationStatus.INVALID, SettlementStatus.BLOCKED_MCP_TOOL_GATE)
        return self._increment_and_check(caller.caller_id)

    def authorize_and_record(self, caller: CallerIdentity, tool_name: str, path: ExecutionPath) -> PerimeterDecision:
        if caller.gateway_verified != ValidationStatus.VALID:
            return PerimeterDecision(ValidationStatus.INVALID, SettlementStatus.BLOCKED_CALLER_AUTH)
        return self._authorize_verified(caller, tool_name, path)


class _InMemorySignerFake:
    def sign_hex(self, key_role: str, payload: bytes) -> str:
        return hmac.new(key_role.encode(), payload, hashlib.sha256).hexdigest()

    def verify_hex(self, key_role: str, payload: bytes, signature_hex: str) -> ValidationStatus:
        expected = self.sign_hex(key_role, payload)
        return ValidationStatus.VALID if hmac.compare_digest(expected, signature_hex) else ValidationStatus.INVALID

    def public_key_hex(self, key_role: str) -> str:
        return hashlib.sha256(key_role.encode()).hexdigest()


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


class _InMemoryLedgerFake:
    def __init__(self) -> None:
        self._seen: set[str] = set()
        self._bundles: list[FullVeraBundle] = []

    def append_bundle(self, bundle: FullVeraBundle, invoice_id: str) -> ValidationStatus:
        if invoice_id in self._seen:
            return ValidationStatus.INVALID
        self._seen.add(invoice_id)
        self._bundles.append(bundle)
        return ValidationStatus.VALID

    def list_bundles(self) -> tuple[FullVeraBundle, ...]:
        return tuple(self._bundles)


class _InMemoryApprovalFake:
    def __init__(self) -> None:
        self._by_invoice: dict[str, str] = {}

    def queue_pending_payout(self, action_id: str, invoice_id: str, gross_cents: int) -> str:
        self._by_invoice.setdefault(invoice_id, "PENDING")
        return self._by_invoice[invoice_id]

    def count_pending(self) -> int:
        return sum(1 for val in self._by_invoice.values() if val == "PENDING")


class _InMemoryModelFake:
    def __init__(self, status_code: int) -> None:
        self._status_code = status_code

    async def complete_audit_prompt(self, request: ModelPromptRequest) -> ModelPromptResult:
        wire = mask_names_strict(
            mask_ibans_only(request.prompt_text).sanitized_text, request.known_names
        ).sanitized_text
        status_map = {
            200: GatewayCallStatus.OK,
            403: GatewayCallStatus.SHIELD_BLOCKED_403,
            429: GatewayCallStatus.THROTTLED_429,
        }
        call_status = status_map.get(self._status_code, GatewayCallStatus.GATEWAY_ERROR)
        reply = screen_reply_strict(
            "Approved DE44 5001 0517 5407 3249 31 for Sabine Krueger.", request.known_names
        ).sanitized_text
        return ModelPromptResult(reply, wire, "fake", call_status, 1, 1, 0, 1)


def _build_signed_bundle(signer: CryptoSignerPort, seq: int, prev: str) -> FullVeraBundle:
    token_base = PdpDecisionToken(
        f"dec-{seq}",
        f"act-{seq}",
        "did:web:a",
        "execute_sepa_payout",
        sha256_hex(b"r"),
        "n",
        "ALLOW",
        "pb",
        "t",
        "t",
        "",
    )
    token = token_base.with_signature(signer.sign_hex("pdp", pdp_token_signing_bytes(token_base)))
    rec_base = ToolExecutionReceipt(
        f"act-{seq}", "execute_sepa_payout", "n", token.request_hash, "DE89...3000", 485000, f"SEPA-{seq}", "h", "t", ""
    )
    receipt = rec_base.with_signature(signer.sign_hex("sepa_tool", receipt_signing_bytes(rec_base)))
    poe_base = ProofOfExecutionRecord(
        seq,
        f"act-{seq}",
        "did:web:a",
        "execute_sepa_payout",
        sha256_hex(pdp_token_signing_bytes(token)),
        sha256_hex(receipt_signing_bytes(receipt)),
        prev,
        "",
        "",
        "t",
    )
    self_hash = compute_poe_self_hash(poe_base)
    poe = poe_base.with_sealed(
        self_hash, signer.sign_hex("pep", poe_signing_bytes(poe_base.with_sealed(self_hash, "")))
    )
    return FullVeraBundle(token=token, receipt=receipt, poe=poe)


@pytest.mark.parametrize(
    "factory", [lambda: _InMemoryPerimeterFake(max_calls=2), lambda: BorisPerimeterAdapter(max_calls=2)]
)
def test_perimeter_port_contract(factory: Callable[[], GatewayPerimeterPort]) -> None:
    perimeter = factory()
    staff = perimeter.authenticate("boris-staff-alice", ExecutionPath.BORIS_PROTECTED)
    assert staff.role == CallerRole.PROPERTY_STAFF
    assert perimeter.authorize_and_record(
        staff, "execute_sepa_payout", ExecutionPath.BORIS_PROTECTED
    ).blocked_status == (SettlementStatus.BLOCKED_MCP_TOOL_GATE)
    admin = perimeter.authenticate("boris-admin-ops", ExecutionPath.BORIS_PROTECTED)
    assert (
        perimeter.authorize_and_record(admin, "execute_sepa_payout", ExecutionPath.BORIS_PROTECTED).allowed
        == ValidationStatus.VALID
    )
    assert (
        perimeter.authorize_and_record(admin, "execute_sepa_payout", ExecutionPath.BORIS_PROTECTED).allowed
        == ValidationStatus.VALID
    )
    assert (
        perimeter.authorize_and_record(admin, "execute_sepa_payout", ExecutionPath.BORIS_PROTECTED).blocked_status
        == SettlementStatus.BLOCKED_THROTTLE
    )


@pytest.mark.parametrize("factory", [lambda p: _InMemorySignerFake(), lambda p: Ed25519Keyring(p / "k.json")])
def test_crypto_signer_port_contract(tmp_path: Path, factory: Callable[[Path], CryptoSignerPort]) -> None:
    signer = factory(tmp_path)
    sig = signer.sign_hex("pdp", b"canonical")
    assert signer.verify_hex("pdp", b"canonical", sig) == ValidationStatus.VALID
    assert signer.verify_hex("pep", b"canonical", sig) == ValidationStatus.INVALID
    assert len(signer.public_key_hex("sepa_tool")) == 64


def test_ed25519_keyring_persists_across_restarts(tmp_path: Path) -> None:
    key_file = tmp_path / "vera_keys.json"
    sig = Ed25519Keyring(key_file).sign_hex("pep", b"persistent-poe-hash")
    assert Ed25519Keyring(key_file).verify_hex("pep", b"persistent-poe-hash", sig) == ValidationStatus.VALID


@pytest.mark.parametrize("factory", [lambda p: _InMemoryNonceFake(), lambda p: SqliteNonceStore(p / "nonce.db")])
def test_nonce_store_port_contract(tmp_path: Path, factory: Callable[[Path], NonceStorePort]) -> None:
    store = factory(tmp_path)
    req_hash = sha256_hex(b"req-1|DE89370400440532013000")
    nonce = store.issue_nonce("act-1", "execute_sepa_payout", req_hash)
    assert store.consume_nonce(nonce, "execute_sepa_payout", sha256_hex(b"tampered")) == ValidationStatus.INVALID
    assert store.consume_nonce(nonce, "other_tool", req_hash) == ValidationStatus.INVALID
    assert store.consume_nonce(nonce, "execute_sepa_payout", req_hash) == ValidationStatus.VALID
    assert store.consume_nonce(nonce, "execute_sepa_payout", req_hash) == ValidationStatus.INVALID


@pytest.mark.parametrize("factory", [lambda p: _InMemoryLedgerFake(), lambda p: SqlitePoeLedger(p / "ledger.db")])
def test_poe_ledger_port_contract_and_idempotency(tmp_path: Path, factory: Callable[[Path], PoeLedgerPort]) -> None:
    signer = Ed25519Keyring(tmp_path / "keys.json")
    ledger = factory(tmp_path)
    bundle = _build_signed_bundle(signer, 1, GENESIS_HASH)
    assert ledger.append_bundle(bundle, "INV-2026-001") == ValidationStatus.VALID
    assert ledger.append_bundle(bundle, "INV-2026-001") == ValidationStatus.INVALID
    loaded = ledger.list_bundles()
    assert len(loaded) == 1
    assert (
        signer.verify_hex("pdp", pdp_token_signing_bytes(loaded[0].token), loaded[0].token.signature_hex)
        == ValidationStatus.VALID
    )
    assert (
        signer.verify_hex("sepa_tool", receipt_signing_bytes(loaded[0].receipt), loaded[0].receipt.signature_hex)
        == ValidationStatus.VALID
    )


@pytest.mark.parametrize("factory", [lambda p: _InMemoryApprovalFake(), lambda p: SqliteDiyApprovalStore(p / "app.db")])
def test_diy_approval_port_contract(tmp_path: Path, factory: Callable[[Path], DiyApprovalPort]) -> None:
    approvals = factory(tmp_path)
    assert approvals.queue_pending_payout("act-1", "INV-1", 485_000) == "PENDING"
    assert approvals.queue_pending_payout("act-2", "INV-1", 485_000) == "PENDING"
    assert approvals.count_pending() == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("use_real_http", [False, True])
@pytest.mark.parametrize(
    ("status_code", "expected"),
    [
        (200, GatewayCallStatus.OK),
        (403, GatewayCallStatus.SHIELD_BLOCKED_403),
        (429, GatewayCallStatus.THROTTLED_429),
        (500, GatewayCallStatus.GATEWAY_ERROR),
    ],
)
async def test_model_client_port_contract(use_real_http: bool, status_code: int, expected: GatewayCallStatus) -> None:
    cfg = BorisGatewayConfig("https://gw.trustboris.ai/v1", "gw-key", "gpt-4o-mini", "or-key", "gpt-4o-mini", "")
    client: ModelClientPort = LlmGatewayAdapter(cfg) if use_real_http else _InMemoryModelFake(status_code)
    req = ModelPromptRequest(
        ExecutionPath.BORIS_PROTECTED,
        LlmExecutionMode.LIVE_MODEL,
        "INV-1",
        "Audit Sabine Krueger DE44 5001 0517 5407 3249 31.",
        ("Sabine Krueger",),
    )
    body = {"choices": [{"message": {"content": "Approved DE44 5001 0517 5407 3249 31 for Sabine Krueger."}}]}
    if use_real_http:
        with respx.mock(assert_all_called=True) as mock_http:
            mock_http.post("https://gw.trustboris.ai/v1/chat/completions").mock(
                return_value=httpx.Response(status_code, json=body)
            )
            res = await client.complete_audit_prompt(req)
    else:
        res = await client.complete_audit_prompt(req)
    assert res.call_status == expected
    assert res.upstream_llm_leaked_pii_count == 0
    assert "DE44 5001" not in res.outbound_prompt_wire
    assert "Sabine Krueger" not in res.summary_text
