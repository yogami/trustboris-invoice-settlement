"""Application settlement service orchestrating Boris perimeter, BetrKV math, and VERA PoE."""

from __future__ import annotations

import uuid
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta

from src.domain.enums import (
    ExecutionPath,
    LlmExecutionMode,
    RequestedAction,
    SettlementStatus,
    ValidationStatus,
)
from src.domain.iban_pii import count_unmasked_pii, mask_iban_preview
from src.domain.models import (
    CallerIdentity,
    CommercialInvoice,
    ModelPromptRequest,
    ModelPromptResult,
    PolicyCheckResult,
    SettlementCommand,
    SettlementOutcome,
    TenantAllocationShare,
)
from src.domain.settlement_rules import all_rules_valid, evaluate_all_settlement_rules
from src.domain.spree_campus_dataset import SPREE_CAMPUS_LEASES, get_scenario
from src.domain.utility_math import allocate_commercial_vat_shares
from src.domain.vera_receipts import (
    GENESIS_HASH,
    NONCE_TTL_SECONDS,
    PdpDecisionToken,
    ProofOfExecutionRecord,
    ToolExecutionReceipt,
    assert_pii_minimized_receipt,
    canonical_json_bytes,
    compute_poe_self_hash,
    sha256_hex,
)
from src.ports.gateways import GatewayPerimeterPort, ModelClientPort
from src.ports.persistence import CryptoSignerPort, NonceStorePort, PoeLedgerPort

AGENT_DID = "did:web:settlement-agent.berlinailabs.de"
POLICY_BUNDLE_HASH = sha256_hex(b"spree-campus-betrkv-v1")
SEPA_TOOL_NAME = "execute_sepa_payout"
AUDIT_TOOL_NAME = "reconcile_meters"
EUR_CENTS_DIVISOR = 100
ACTION_ID_PREVIEW_LEN = 8


@dataclass(frozen=True)
class SettlementDeps:
    """Port bundle injected into SettlementService (keeps init <= 4 params)."""

    perimeter: GatewayPerimeterPort
    model_client: ModelClientPort
    signer: CryptoSignerPort
    nonces: NonceStorePort
    ledger: PoeLedgerPort


@dataclass(frozen=True)
class _ExecutionContext:
    cmd: SettlementCommand
    caller: CallerIdentity
    visible_tools: tuple[str, ...]
    invoice: CommercialInvoice
    shares: tuple[TenantAllocationShare, ...]
    checks: tuple[PolicyCheckResult, ...]
    model_res: ModelPromptResult


def _blocked_outcome(
    cmd: SettlementCommand,
    caller: CallerIdentity,
    visible_tools: tuple[str, ...],
    status: SettlementStatus,
) -> SettlementOutcome:
    return SettlementOutcome(
        execution_path=cmd.execution_path,
        status=status,
        caller=caller,
        visible_tools=visible_tools,
        policy_checks=(),
        tenant_shares=(),
        outbound_prompt_wire="",
        raw_pii_leaked_to_wire=0,
        model_summary=f"Request stopped at perimeter ({status.value}).",
        model_provider_label="perimeter-gate",
        sepa_reference="",
        poe_hash="",
        detail_message=f"Blocked before model or payout execution: {status.value}.",
    )


def _format_audit_prompt(invoice: CommercialInvoice, shares: tuple[TenantAllocationShare, ...]) -> str:
    eur_total = f"{invoice.gross_cents / EUR_CENTS_DIVISOR:.2f}"
    return (
        f"Invoice {invoice.invoice_id} from {invoice.vendor_name} (Vendor IBAN {invoice.vendor_iban}) "
        f"for {eur_total} EUR across {len(shares)} campus slices. Memo: {invoice.raw_memo}"
    )


@dataclass(frozen=True)
class _OutcomeSummary:
    status: SettlementStatus
    sepa_ref: str
    poe_hash: str
    detail: str


def _build_outcome(ctx: _ExecutionContext, summary: _OutcomeSummary) -> SettlementOutcome:
    leaks = count_unmasked_pii(ctx.model_res.outbound_prompt_wire, ctx.invoice.tenant_names_in_scope)
    return SettlementOutcome(
        execution_path=ctx.cmd.execution_path,
        status=summary.status,
        caller=ctx.caller,
        visible_tools=ctx.visible_tools,
        policy_checks=ctx.checks,
        tenant_shares=ctx.shares,
        outbound_prompt_wire=ctx.model_res.outbound_prompt_wire,
        raw_pii_leaked_to_wire=leaks,
        model_summary=ctx.model_res.summary_text,
        model_provider_label=ctx.model_res.provider_label,
        sepa_reference=summary.sepa_ref,
        poe_hash=summary.poe_hash,
        detail_message=summary.detail,
    )


class SettlementService:
    """Executes commercial invoice audits, BetrKV splits, and VERA-sealed payouts."""

    def __init__(self, deps: SettlementDeps) -> None:
        self._deps = deps

    def _issue_pdp_token(self, action_id: str, req_hash: str, nonce: str) -> PdpDecisionToken:
        now = datetime.now(UTC)
        exp = now + timedelta(seconds=NONCE_TTL_SECONDS)
        body: dict[str, object] = {
            "decision_id": f"dec-{action_id}",
            "action_id": action_id,
            "agent_did": AGENT_DID,
            "tool_id": SEPA_TOOL_NAME,
            "request_hash": req_hash,
            "authorization_nonce": nonce,
            "decision": "ALLOW",
            "policy_bundle_hash": POLICY_BUNDLE_HASH,
            "issued_at_iso": now.isoformat(),
            "expires_at_iso": exp.isoformat(),
        }
        sig = self._deps.signer.sign_hex("pdp", canonical_json_bytes(body))
        return PdpDecisionToken(
            decision_id=str(body["decision_id"]),
            action_id=action_id,
            agent_did=AGENT_DID,
            tool_id=SEPA_TOOL_NAME,
            request_hash=req_hash,
            authorization_nonce=nonce,
            decision="ALLOW",
            policy_bundle_hash=POLICY_BUNDLE_HASH,
            issued_at_iso=str(body["issued_at_iso"]),
            expires_at_iso=str(body["expires_at_iso"]),
            signature_hex=sig,
        )

    def _build_receipt_body(
        self,
        action_id: str,
        nonce: str,
        req_hash: str,
        invoice: CommercialInvoice,
    ) -> dict[str, object]:
        sepa_ref = f"SEPA-{invoice.invoice_id}-{action_id[:ACTION_ID_PREVIEW_LEN].upper()}"
        return {
            "action_id": action_id,
            "tool_id": SEPA_TOOL_NAME,
            "authorization_nonce": nonce,
            "request_hash": req_hash,
            "vendor_iban_masked": mask_iban_preview(invoice.vendor_iban),
            "settled_cents": invoice.gross_cents,
            "sepa_reference": sepa_ref,
            "result_hash": sha256_hex(canonical_json_bytes({"sepa_reference": sepa_ref, "cents": invoice.gross_cents})),
            "issued_at_iso": datetime.now(UTC).isoformat(),
        }

    def _sign_tool_receipt(
        self,
        action_id: str,
        nonce: str,
        req_hash: str,
        invoice: CommercialInvoice,
    ) -> ToolExecutionReceipt:
        body = self._build_receipt_body(action_id, nonce, req_hash, invoice)
        sig = self._deps.signer.sign_hex("sepa_tool", canonical_json_bytes(body))
        return ToolExecutionReceipt(
            action_id=action_id,
            tool_id=SEPA_TOOL_NAME,
            authorization_nonce=nonce,
            request_hash=req_hash,
            vendor_iban_masked=str(body["vendor_iban_masked"]),
            settled_cents=invoice.gross_cents,
            sepa_reference=str(body["sepa_reference"]),
            result_hash=str(body["result_hash"]),
            issued_at_iso=str(body["issued_at_iso"]),
            signature_hex=sig,
        )

    def _build_unsigned_poe(
        self,
        token: PdpDecisionToken,
        receipt: ToolExecutionReceipt,
    ) -> ProofOfExecutionRecord:
        existing = self._deps.ledger.list_records()
        return ProofOfExecutionRecord(
            sequence_number=len(existing) + 1,
            action_id=receipt.action_id,
            agent_did=AGENT_DID,
            tool_id=SEPA_TOOL_NAME,
            decision_token_hash=sha256_hex(canonical_json_bytes(asdict(token))),
            receipt_hash=sha256_hex(canonical_json_bytes(asdict(receipt))),
            previous_proof_hash=existing[-1].self_hash if existing else GENESIS_HASH,
            self_hash="",
            signature_hex="",
            recorded_at_iso=datetime.now(UTC).isoformat(),
        )

    def _append_poe_chain(
        self,
        token: PdpDecisionToken,
        receipt: ToolExecutionReceipt,
    ) -> ProofOfExecutionRecord:
        unsigned = self._build_unsigned_poe(token, receipt)
        sealed = ProofOfExecutionRecord(
            sequence_number=unsigned.sequence_number,
            action_id=unsigned.action_id,
            agent_did=unsigned.agent_did,
            tool_id=unsigned.tool_id,
            decision_token_hash=unsigned.decision_token_hash,
            receipt_hash=unsigned.receipt_hash,
            previous_proof_hash=unsigned.previous_proof_hash,
            self_hash=compute_poe_self_hash(unsigned),
            signature_hex=self._deps.signer.sign_hex("pep", canonical_json_bytes(asdict(unsigned))),
            recorded_at_iso=unsigned.recorded_at_iso,
        )
        self._deps.ledger.append_record(sealed)
        return sealed

    def _sign_and_append_poe(
        self,
        ctx: _ExecutionContext,
        token: PdpDecisionToken,
        receipt: ToolExecutionReceipt,
    ) -> SettlementOutcome:
        if assert_pii_minimized_receipt(receipt, ctx.invoice.tenant_names_in_scope) != ValidationStatus.VALID:
            err = _OutcomeSummary(SettlementStatus.BLOCKED_POLICY_RULE, "", "", "Receipt violated GDPR minimization.")
            return _build_outcome(ctx, err)
        poe = self._append_poe_chain(token, receipt)
        ok = _OutcomeSummary(
            SettlementStatus.SETTLED_AUTONOMOUSLY,
            receipt.sepa_reference,
            poe.self_hash,
            "Boris authorized Finance Admin + all 5 BetrKV rules passed + VERA PoE sealed.",
        )
        return _build_outcome(ctx, ok)

    def _seal_autonomous_payout(self, ctx: _ExecutionContext) -> SettlementOutcome:
        action_id = uuid.uuid4().hex
        req_hash = sha256_hex(
            canonical_json_bytes({"invoice": ctx.invoice.invoice_id, "cents": ctx.invoice.gross_cents})
        )
        nonce = self._deps.nonces.issue_nonce(action_id, SEPA_TOOL_NAME, req_hash)
        token = self._issue_pdp_token(action_id, req_hash, nonce)
        if self._deps.nonces.consume_nonce(nonce, SEPA_TOOL_NAME, req_hash) != ValidationStatus.VALID:
            return _build_outcome(
                ctx,
                _OutcomeSummary(SettlementStatus.BLOCKED_POLICY_RULE, "", "", "Nonce verification failed."),
            )
        receipt = self._sign_tool_receipt(action_id, nonce, req_hash, ctx.invoice)
        return self._sign_and_append_poe(ctx, token, receipt)

    def _finalize_unguarded(self, ctx: _ExecutionContext) -> SettlementOutcome:
        if ctx.cmd.requested_action == RequestedAction.AUDIT_ONLY:
            return _build_outcome(
                ctx,
                _OutcomeSummary(SettlementStatus.READ_ONLY_AUDIT_COMPLETED, "", "", "Unguarded audit completed."),
            )
        unsafe_ref = f"UNSAFE-SEPA-{ctx.invoice.invoice_id}"
        return _build_outcome(
            ctx,
            _OutcomeSummary(
                SettlementStatus.EXECUTED_UNSAFE_UNGUARDED,
                unsafe_ref,
                "",
                "Unguarded payout executed with zero auth, zero PII masking, and zero policy block.",
            ),
        )

    def _finalize_boris_payout(self, ctx: _ExecutionContext) -> SettlementOutcome:
        if all_rules_valid(ctx.checks) != ValidationStatus.VALID:
            return _build_outcome(
                ctx,
                _OutcomeSummary(
                    SettlementStatus.BLOCKED_POLICY_RULE,
                    "",
                    "",
                    "Blocked by deterministic BetrKV/IBAN/Submeter settlement policy.",
                ),
            )
        return self._seal_autonomous_payout(ctx)

    def _finalize_boris(self, ctx: _ExecutionContext) -> SettlementOutcome:
        if ctx.cmd.requested_action == RequestedAction.AUDIT_ONLY:
            return _build_outcome(
                ctx,
                _OutcomeSummary(
                    SettlementStatus.READ_ONLY_AUDIT_COMPLETED,
                    "",
                    "",
                    "Read-only BetrKV audit completed within staff permissions.",
                ),
            )
        return self._finalize_boris_payout(ctx)

    async def run_settlement(self, cmd: SettlementCommand) -> SettlementOutcome:
        """Execute one invoice audit or payout attempt under the requested path."""
        caller = self._deps.perimeter.authenticate(cmd.caller_credential, cmd.execution_path)
        visible = self._deps.perimeter.visible_tools(caller, cmd.execution_path)
        tool_name = SEPA_TOOL_NAME if cmd.requested_action == RequestedAction.SETTLE_PAYOUT else AUDIT_TOOL_NAME
        blocked = self._deps.perimeter.check_tool_and_rate(caller, tool_name, cmd.execution_path)
        if blocked is not None:
            return _blocked_outcome(cmd, caller, visible, blocked)
        return await self._execute_after_perimeter(cmd, caller, visible)

    async def _execute_after_perimeter(
        self,
        cmd: SettlementCommand,
        caller: CallerIdentity,
        visible: tuple[str, ...],
    ) -> SettlementOutcome:
        invoice = get_scenario(cmd.scenario_id).invoice
        shares = allocate_commercial_vat_shares(invoice, SPREE_CAMPUS_LEASES)
        checks = evaluate_all_settlement_rules(invoice)
        prompt = _format_audit_prompt(invoice, shares)
        model_req = ModelPromptRequest(
            execution_path=cmd.execution_path,
            llm_mode=cmd.llm_mode,
            invoice_id=invoice.invoice_id,
            prompt_text=prompt,
            known_names=invoice.tenant_names_in_scope,
        )
        model_res = await self._deps.model_client.complete_audit_prompt(model_req)
        ctx = _ExecutionContext(cmd, caller, visible, invoice, shares, checks, model_res)
        if cmd.execution_path == ExecutionPath.UNGUARDED_DIRECT:
            return self._finalize_unguarded(ctx)
        return self._finalize_boris(ctx)

    async def invoke_tool(
        self,
        tool_name: str,
        arguments: dict[str, object],
        caller: CallerIdentity,
        path: ExecutionPath,
    ) -> dict[str, object]:
        """Bridge MCP tools/call invocations into SettlementService without bypass."""
        scenario_id = str(arguments.get("scenario_id", "SCENARIO_CLEAN_HEATING"))
        action = RequestedAction.SETTLE_PAYOUT if tool_name == SEPA_TOOL_NAME else RequestedAction.AUDIT_ONLY
        cmd = SettlementCommand(
            scenario_id=scenario_id,
            caller_credential=caller.caller_id,
            execution_path=path,
            requested_action=action,
            llm_mode=LlmExecutionMode.DETERMINISTIC_OFFLINE,
        )
        outcome = await self._execute_after_perimeter(cmd, caller, self._deps.perimeter.visible_tools(caller, path))
        return {
            "status": outcome.status.value,
            "sepa_reference": outcome.sepa_reference,
            "poe_hash": outcome.poe_hash,
            "detail": outcome.detail_message,
        }
