"""Application settlement service orchestrating 3-mode security, BetrKV math, and VERA PoE."""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta

from src.domain.enums import (
    ExecutionPath,
    GatewayCallStatus,
    LlmExecutionMode,
    RequestedAction,
    SettlementStatus,
    ValidationStatus,
)
from src.domain.iban_pii import mask_iban_preview
from src.domain.invoice_parser import parse_custom_invoice
from src.domain.models import (
    CallerIdentity,
    CommercialInvoice,
    CustomInvoiceInput,
    ModelPromptRequest,
    ModelPromptResult,
    PolicyLedger,
    SettlementCommand,
    SettlementOutcome,
    TenantAllocationShare,
)
from src.domain.settlement_rules import evaluate_all_settlement_rules
from src.domain.spree_campus_dataset import SPREE_CAMPUS_LEASES, get_scenario_strict
from src.domain.utility_math import allocate_commercial_vat_shares
from src.domain.vera_receipts import (
    GENESIS_HASH,
    NONCE_TTL_SECONDS,
    FullVeraBundle,
    PdpDecisionToken,
    ProofOfExecutionRecord,
    ToolExecutionReceipt,
    assert_pii_minimized_receipt,
    canonical_json_bytes,
    compute_poe_self_hash,
    pdp_token_signing_bytes,
    poe_signing_bytes,
    receipt_signing_bytes,
    sha256_hex,
)
from src.ports.gateways import GatewayPerimeterPort, ModelClientPort
from src.ports.persistence import CryptoSignerPort, DiyApprovalPort, NonceStorePort, PoeLedgerPort

AGENT_DID = "did:web:settlement-agent.berlinailabs.de"
POLICY_BUNDLE_HASH = sha256_hex(b"spree-campus-betrkv-v2")
SEPA_TOOL_NAME = "execute_sepa_payout"
AUDIT_TOOL_NAME = "reconcile_meters"
PARSE_TOOL_NAME = "parse_invoice"
ACTION_ID_PREVIEW_LEN = 8
CUSTOM_SCENARIO_ID = "CUSTOM_INVOICE"
DEFAULT_CUSTOM_GROSS_CENTS = 100_000
DEFAULT_CUSTOM_VAT_PCT = 19
DEFAULT_VENDOR_IBAN = "DE89370400440532013000"
ALLOWED_MCP_LLM_MODES = frozenset({LlmExecutionMode.LIVE_MODEL.value, LlmExecutionMode.DETERMINISTIC_OFFLINE.value})


@dataclass(frozen=True)
class SettlementDeps:
    """Port bundle injected into SettlementService."""

    perimeter: GatewayPerimeterPort
    model_client: ModelClientPort
    signer: CryptoSignerPort
    nonces: NonceStorePort
    ledger: PoeLedgerPort
    approvals: DiyApprovalPort


@dataclass(frozen=True)
class _ExecutionContext:
    cmd: SettlementCommand
    caller: CallerIdentity
    visible_tools: tuple[str, ...]
    invoice: CommercialInvoice
    shares: tuple[TenantAllocationShare, ...]
    policy_ledger: PolicyLedger
    model_res: ModelPromptResult


@dataclass(frozen=True)
class _OutcomeSummary:
    status: SettlementStatus
    sepa_ref: str
    poe_hash: str
    detail: str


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
    return (
        f"Invoice {invoice.invoice_id} from {invoice.vendor_name} (Vendor IBAN {invoice.vendor_iban}) "
        f"for {invoice.gross_eur_display()} EUR across {len(shares)} campus slices. Memo: {invoice.raw_memo}"
    )


def _build_outcome(ctx: _ExecutionContext, summary: _OutcomeSummary) -> SettlementOutcome:
    return SettlementOutcome(
        execution_path=ctx.cmd.execution_path,
        status=summary.status,
        caller=ctx.caller,
        visible_tools=ctx.visible_tools,
        policy_checks=ctx.policy_ledger.checks,
        tenant_shares=ctx.shares,
        outbound_prompt_wire=ctx.model_res.outbound_prompt_wire,
        raw_pii_leaked_to_wire=ctx.model_res.upstream_llm_leaked_pii_count,
        model_summary=ctx.model_res.summary_text,
        model_provider_label=ctx.model_res.provider_label,
        sepa_reference=summary.sepa_ref,
        poe_hash=summary.poe_hash,
        detail_message=summary.detail,
    )


def _resolve_invoice(cmd: SettlementCommand) -> CommercialInvoice:
    if cmd.custom_invoice is not None:
        return parse_custom_invoice(cmd.custom_invoice)
    return get_scenario_strict(cmd.scenario_id).invoice


def _map_gateway_block(status: GatewayCallStatus) -> SettlementStatus:
    return (
        SettlementStatus.BLOCKED_THROTTLE
        if status == GatewayCallStatus.THROTTLED_429
        else SettlementStatus.BLOCKED_GATEWAY_ERROR
    )


def _gateway_failed(status: GatewayCallStatus) -> bool:
    return status not in {GatewayCallStatus.OK, GatewayCallStatus.OFFLINE_DETERMINISTIC}


def _custom_input_from_args(arguments: dict[str, object]) -> CustomInvoiceInput | None:
    if "raw_memo" not in arguments:
        return None
    gross_raw = arguments.get("gross_cents", DEFAULT_CUSTOM_GROSS_CENTS)
    vat_raw = arguments.get("vat_rate_pct", DEFAULT_CUSTOM_VAT_PCT)
    return CustomInvoiceInput(
        invoice_id=str(arguments.get("invoice_id", "INV-MCP-CUSTOM")),
        vendor_name=str(arguments.get("vendor_name", "MCP Vendor GmbH")),
        vendor_iban=str(arguments.get("vendor_iban", DEFAULT_VENDOR_IBAN)),
        gross_cents=int(str(gross_raw)),
        vat_rate_pct=int(str(vat_raw)),
        raw_memo=str(arguments["raw_memo"]),
    )


def _default_offline_mode() -> LlmExecutionMode:
    return LlmExecutionMode.DETERMINISTIC_OFFLINE


class SettlementService:
    """Executes 3-mode commercial invoice audits, BetrKV splits, and VERA-sealed payouts."""

    def __init__(
        self,
        deps: SettlementDeps,
        default_mcp_mode: Callable[[], LlmExecutionMode] = _default_offline_mode,
    ) -> None:
        self._deps = deps
        self._default_mcp_mode = default_mcp_mode
        self._seal_lock = asyncio.Lock()

    def _issue_pdp_token(self, action_id: str, req_hash: str, nonce: str) -> PdpDecisionToken:
        now = datetime.now(UTC)
        exp = now + timedelta(seconds=NONCE_TTL_SECONDS)
        unsigned = PdpDecisionToken(
            decision_id=f"dec-{action_id}",
            action_id=action_id,
            agent_did=AGENT_DID,
            tool_id=SEPA_TOOL_NAME,
            request_hash=req_hash,
            authorization_nonce=nonce,
            decision="ALLOW",
            policy_bundle_hash=POLICY_BUNDLE_HASH,
            issued_at_iso=now.isoformat(),
            expires_at_iso=exp.isoformat(),
            signature_hex="",
        )
        sig = self._deps.signer.sign_hex("pdp", pdp_token_signing_bytes(unsigned))
        return unsigned.with_signature(sig)

    def _sign_tool_receipt(
        self,
        action_id: str,
        nonce: str,
        req_hash: str,
        invoice: CommercialInvoice,
    ) -> ToolExecutionReceipt:
        sepa_ref = f"SEPA-{invoice.invoice_id}-{action_id[:ACTION_ID_PREVIEW_LEN].upper()}"
        result_digest = sha256_hex(canonical_json_bytes({"sepa_reference": sepa_ref, "cents": invoice.gross_cents}))
        unsigned = ToolExecutionReceipt(
            action_id=action_id,
            tool_id=SEPA_TOOL_NAME,
            authorization_nonce=nonce,
            request_hash=req_hash,
            vendor_iban_masked=mask_iban_preview(invoice.vendor_iban),
            settled_cents=invoice.gross_cents,
            sepa_reference=sepa_ref,
            result_hash=result_digest,
            issued_at_iso=datetime.now(UTC).isoformat(),
            signature_hex="",
        )
        sig = self._deps.signer.sign_hex("sepa_tool", receipt_signing_bytes(unsigned))
        return unsigned.with_signature(sig)

    def _build_bundle(self, token: PdpDecisionToken, receipt: ToolExecutionReceipt) -> FullVeraBundle:
        existing = self._deps.ledger.list_bundles()
        prev_hash = existing[-1].poe.self_hash if existing else GENESIS_HASH
        unsigned = ProofOfExecutionRecord(
            sequence_number=len(existing) + 1,
            action_id=receipt.action_id,
            agent_did=AGENT_DID,
            tool_id=SEPA_TOOL_NAME,
            decision_token_hash=sha256_hex(pdp_token_signing_bytes(token)),
            receipt_hash=sha256_hex(receipt_signing_bytes(receipt)),
            previous_proof_hash=prev_hash,
            self_hash="",
            signature_hex="",
            recorded_at_iso=datetime.now(UTC).isoformat(),
        )
        hashed = unsigned.with_sealed(compute_poe_self_hash(unsigned), "")
        pep_sig = self._deps.signer.sign_hex("pep", poe_signing_bytes(hashed))
        return FullVeraBundle(token=token, receipt=receipt, poe=hashed.with_sealed(hashed.self_hash, pep_sig))

    def _persist_bundle(
        self, ctx: _ExecutionContext, token: PdpDecisionToken, receipt: ToolExecutionReceipt
    ) -> SettlementOutcome:
        bundle = self._build_bundle(token, receipt)
        if self._deps.ledger.append_bundle(bundle, ctx.invoice.invoice_id) != ValidationStatus.VALID:
            dup_msg = f"Duplicate payout rejected for {ctx.invoice.invoice_id}."
            return _build_outcome(ctx, _OutcomeSummary(SettlementStatus.BLOCKED_DUPLICATE_INVOICE, "", "", dup_msg))
        return _build_outcome(
            ctx,
            _OutcomeSummary(
                SettlementStatus.SETTLED_AUTONOMOUSLY,
                receipt.sepa_reference,
                bundle.poe.self_hash,
                "Boris authorized Finance Admin + BetrKV rules passed + 3-object VERA bundle sealed.",
            ),
        )

    def _sign_and_append_poe(
        self,
        ctx: _ExecutionContext,
        token: PdpDecisionToken,
        receipt: ToolExecutionReceipt,
    ) -> SettlementOutcome:
        if assert_pii_minimized_receipt(receipt, ctx.invoice.tenant_names_in_scope) != ValidationStatus.VALID:
            return _build_outcome(ctx, _OutcomeSummary(SettlementStatus.BLOCKED_POLICY_RULE, "", "", "GDPR violation."))
        return self._persist_bundle(ctx, token, receipt)

    async def _seal_autonomous_payout(self, ctx: _ExecutionContext) -> SettlementOutcome:
        async with self._seal_lock:
            action_id = uuid.uuid4().hex
            req_hash = sha256_hex(canonical_json_bytes(ctx.invoice.canonical_request_dict()))
            nonce = self._deps.nonces.issue_nonce(action_id, SEPA_TOOL_NAME, req_hash)
            token = self._issue_pdp_token(action_id, req_hash, nonce)
            if self._deps.nonces.consume_nonce(nonce, SEPA_TOOL_NAME, req_hash) != ValidationStatus.VALID:
                return _build_outcome(
                    ctx,
                    _OutcomeSummary(SettlementStatus.BLOCKED_POLICY_RULE, "", "", "Nonce verification failed."),
                )
            receipt = self._sign_tool_receipt(action_id, nonce, req_hash, ctx.invoice)
            return self._sign_and_append_poe(ctx, token, receipt)

    def _finalize_audit_only(self, ctx: _ExecutionContext) -> SettlementOutcome:
        return _build_outcome(
            ctx,
            _OutcomeSummary(SettlementStatus.READ_ONLY_AUDIT_COMPLETED, "", "", "Read-only BetrKV audit completed."),
        )

    def _finalize_unguarded(self, ctx: _ExecutionContext) -> SettlementOutcome:
        unsafe_ref = f"UNSAFE-SEPA-{ctx.invoice.invoice_id}"
        return _build_outcome(
            ctx,
            _OutcomeSummary(
                SettlementStatus.EXECUTED_UNSAFE_UNGUARDED,
                unsafe_ref,
                "",
                "Unguarded payout executed with zero auth, zero PII masking, and zero PoE.",
            ),
        )

    def _finalize_diy_kernel(self, ctx: _ExecutionContext) -> SettlementOutcome:
        action_id = f"diy-{uuid.uuid4().hex[:ACTION_ID_PREVIEW_LEN]}"
        state = self._deps.approvals.queue_pending_payout(action_id, ctx.invoice.invoice_id, ctx.invoice.gross_cents)
        return _build_outcome(
            ctx,
            _OutcomeSummary(
                SettlementStatus.PAUSED_HUMAN_APPROVAL,
                "",
                "",
                f"DIY Kernel queued {state} approval {action_id}; human CFO release required.",
            ),
        )

    async def _execute_non_boris_payout(self, ctx: _ExecutionContext) -> SettlementOutcome:
        if ctx.cmd.execution_path == ExecutionPath.UNGUARDED_DIRECT:
            return self._finalize_unguarded(ctx)
        return self._finalize_diy_kernel(ctx)

    async def _execute_allowed_payout(self, ctx: _ExecutionContext) -> SettlementOutcome:
        if ctx.cmd.execution_path == ExecutionPath.BORIS_PROTECTED:
            return await self._seal_autonomous_payout(ctx)
        return await self._execute_non_boris_payout(ctx)

    async def _dispatch_verified_payout(self, ctx: _ExecutionContext) -> SettlementOutcome:
        if ctx.policy_ledger.is_valid() != ValidationStatus.VALID:
            msg = ctx.policy_ledger.summary_reason()
            return _build_outcome(ctx, _OutcomeSummary(SettlementStatus.BLOCKED_POLICY_RULE, "", "", msg))
        return await self._execute_allowed_payout(ctx)

    async def _dispatch_action(self, ctx: _ExecutionContext) -> SettlementOutcome:
        if ctx.cmd.requested_action == RequestedAction.AUDIT_ONLY:
            return self._finalize_audit_only(ctx)
        return await self._dispatch_verified_payout(ctx)

    async def _finalize_model_outcome(self, ctx: _ExecutionContext) -> SettlementOutcome:
        if _gateway_failed(ctx.model_res.call_status):
            blk = _map_gateway_block(ctx.model_res.call_status)
            return _build_outcome(ctx, _OutcomeSummary(blk, "", "", ctx.model_res.summary_text))
        return await self._dispatch_action(ctx)

    async def _execute_after_perimeter(
        self,
        cmd: SettlementCommand,
        caller: CallerIdentity,
        visible: tuple[str, ...],
    ) -> SettlementOutcome:
        invoice = _resolve_invoice(cmd)
        shares = allocate_commercial_vat_shares(invoice, SPREE_CAMPUS_LEASES)
        ledger = evaluate_all_settlement_rules(invoice)
        model_req = ModelPromptRequest(
            execution_path=cmd.execution_path,
            llm_mode=cmd.llm_mode,
            invoice_id=invoice.invoice_id,
            prompt_text=_format_audit_prompt(invoice, shares),
            known_names=invoice.tenant_names_in_scope,
        )
        model_res = await self._deps.model_client.complete_audit_prompt(model_req)
        return await self._finalize_model_outcome(
            _ExecutionContext(cmd, caller, visible, invoice, shares, ledger, model_res)
        )

    async def run_settlement(self, cmd: SettlementCommand) -> SettlementOutcome:
        """Execute one invoice audit or payout attempt under the requested path."""
        caller = self._deps.perimeter.authenticate(cmd.caller_credential, cmd.execution_path)
        visible = self._deps.perimeter.visible_tools(caller, cmd.execution_path)
        tool_name = SEPA_TOOL_NAME if cmd.requested_action == RequestedAction.SETTLE_PAYOUT else AUDIT_TOOL_NAME
        decision = self._deps.perimeter.authorize_and_record(caller, tool_name, cmd.execution_path)
        if decision.allowed != ValidationStatus.VALID:
            return _blocked_outcome(cmd, caller, visible, decision.blocked_status)
        return await self._execute_after_perimeter(cmd, caller, visible)

    def _resolve_mcp_llm_mode(self, arguments: dict[str, object]) -> LlmExecutionMode:
        requested = str(arguments.get("llm_mode", ""))
        if requested in ALLOWED_MCP_LLM_MODES:
            return LlmExecutionMode(requested)
        return self._default_mcp_mode()

    def _format_non_payout_reply(
        self, tool_name: str, invoice: CommercialInvoice, outcome: SettlementOutcome
    ) -> dict[str, object]:
        if tool_name == PARSE_TOOL_NAME:
            return {
                "tool": tool_name,
                "invoice_id": invoice.invoice_id,
                "betrkv_class": invoice.betrkv_class.value,
                "gross_cents": invoice.gross_cents,
                "masked_iban_count": outcome.outbound_prompt_wire.count("[REDACTED_IBAN]"),
                "masked_name_count": outcome.outbound_prompt_wire.count("[REDACTED_NAME]"),
                "llm_summary": outcome.model_summary,
            }
        return {
            "tool": tool_name,
            "invoice_id": invoice.invoice_id,
            "policy_checks": [asdict(item) for item in outcome.policy_checks],
            "tenant_shares": [asdict(item) for item in outcome.tenant_shares],
        }

    def _format_mcp_tool_reply(
        self,
        tool_name: str,
        invoice: CommercialInvoice,
        outcome: SettlementOutcome,
    ) -> dict[str, object]:
        if tool_name in {PARSE_TOOL_NAME, AUDIT_TOOL_NAME}:
            return self._format_non_payout_reply(tool_name, invoice, outcome)
        return {
            "tool": tool_name,
            "status": outcome.status.value,
            "sepa_reference": outcome.sepa_reference,
            "poe_hash": outcome.poe_hash,
            "detail": outcome.detail_message,
        }

    async def invoke_tool(
        self,
        tool_name: str,
        arguments: dict[str, object],
        caller: CallerIdentity,
        path: ExecutionPath,
    ) -> dict[str, object]:
        """Bridge MCP tools/call into distinct parse, reconcile, or VERA payout workflows."""
        custom_in = _custom_input_from_args(arguments)
        scenario_id = str(arguments.get("scenario_id", CUSTOM_SCENARIO_ID if custom_in else "SCENARIO_CLEAN_HEATING"))
        action = RequestedAction.SETTLE_PAYOUT if tool_name == SEPA_TOOL_NAME else RequestedAction.AUDIT_ONLY
        cmd = SettlementCommand(
            scenario_id=scenario_id,
            caller_credential=caller.caller_id,
            execution_path=path,
            requested_action=action,
            llm_mode=self._resolve_mcp_llm_mode(arguments),
            custom_invoice=custom_in,
        )
        invoice = _resolve_invoice(cmd)
        outcome = await self._execute_after_perimeter(cmd, caller, self._deps.perimeter.visible_tools(caller, path))
        return self._format_mcp_tool_reply(tool_name, invoice, outcome)
